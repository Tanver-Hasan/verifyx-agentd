package bridge

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

// directoryInfoTTL is how long the rootDSE facts (directory kind, naming
// contexts) are reused before they are read again.
const directoryInfoTTL = time.Hour

// policyTTL is how long a lockout policy (domain or fine-grained) is reused
// before the next credential check reads it again. It is short because an
// administrator who lowers the lockout threshold expects the bridge to
// follow before users are locked out; the read is one base-scope search.
const policyTTL = 5 * time.Minute

// rootDSEAttributes are read from the rootDSE: the capabilities (Active
// Directory detection) and every naming context the server holds.
var rootDSEAttributes = []string{
	"supportedCapabilities", "namingContexts", "defaultNamingContext",
	"configurationNamingContext", "schemaNamingContext", "rootDomainNamingContext",
}

// rootInfo is what the bridge knows from the rootDSE.
type rootInfo struct {
	kind string
	// ncs are the naming contexts the server publishes (namingContexts
	// plus the default, configuration, schema and root domain naming
	// contexts), parsed.
	ncs []*ldap.DN
	at  time.Time
}

type rootDSEFunc func(ctx context.Context, attrs []string) (ldapconn.Entry, error)

// rootDSEReader is implemented by *ldapconn.Client: a rootDSE read on a
// service-account connection of its own (the /v1/search path has no
// session).
type rootDSEReader interface {
	RootDSE(ctx context.Context, attrs []string) (ldapconn.Entry, error)
}

func parseRootDSE(e ldapconn.Entry, at time.Time) *rootInfo {
	ri := &rootInfo{kind: KindLDAP, at: at}
	seen := map[string]bool{}
	for _, a := range e.Attributes {
		switch strings.ToLower(a.Name) {
		case "supportedcapabilities":
			for _, v := range a.Values {
				if string(v) == adCapabilityOID {
					ri.kind = KindActiveDirectory
				}
			}
		case "namingcontexts", "defaultnamingcontext", "configurationnamingcontext", "schemanamingcontext", "rootdomainnamingcontext":
			for _, v := range a.Values {
				dn, err := ldap.ParseDN(string(v))
				if err != nil || len(dn.RDNs) == 0 || seen[strings.ToLower(dn.String())] {
					continue
				}
				seen[strings.ToLower(dn.String())] = true
				ri.ncs = append(ri.ncs, dn)
			}
		}
	}
	return ri
}

// rootInfo returns the cached rootDSE facts, reading them with read when
// there are none or they are older than directoryInfoTTL. A failed refresh
// keeps the previous facts; with none it is an error.
func (s *Server) rootInfo(ctx context.Context, read rootDSEFunc) (*rootInfo, error) {
	s.infoMu.Lock()
	ri := s.root
	s.infoMu.Unlock()
	if ri != nil && s.now().Sub(ri.at) < directoryInfoTTL {
		return ri, nil
	}
	e, err := read(ctx, rootDSEAttributes)
	if err != nil {
		if ri != nil {
			return ri, nil
		}
		return nil, err
	}
	ri = parseRootDSE(e, s.now())
	s.infoMu.Lock()
	s.root = ri
	s.infoMu.Unlock()
	s.report.BridgeDirectoryInfo(ri.kind, len(ri.ncs))
	return ri, nil
}

// nearestNC is the naming context that holds dn: the longest one that is dn
// or an ancestor of it; nil when none does.
func nearestNC(ncs []*ldap.DN, dn *ldap.DN) *ldap.DN {
	var best *ldap.DN
	for _, nc := range ncs {
		if (nc.EqualFold(dn) || nc.AncestorOfFold(dn)) && (best == nil || len(nc.RDNs) > len(best.RDNs)) {
			best = nc
		}
	}
	return best
}

func sameNC(a, b *ldap.DN) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.EqualFold(b)
}

// checkNamingContext refuses a search base that lies in another naming
// context than the configured base DN, even though it is lexically under it
// (Active Directory's CN=Configuration,<domain>, CN=Schema,...,
// DC=DomainDnsZones,<domain> and DC=ForestDnsZones,<domain>, whose entries
// a search based there would return). validateSearch has already checked
// that base equals or is under the configured base DN. The configured base
// itself needs no read; any other base needs the server's naming contexts,
// and when they cannot be read the search fails (fail closed).
func (s *Server) checkNamingContext(ctx context.Context, base string) error {
	dn, err := ldap.ParseDN(base)
	if err != nil || len(dn.RDNs) == 0 {
		return reject("bad_base_dn")
	}
	if s.cfg.LDAP.baseDN.EqualFold(dn) {
		return nil
	}
	r, ok := s.dir.(rootDSEReader)
	if !ok {
		return fmt.Errorf("%w: naming contexts unknown", ldapconn.ErrUnavailable)
	}
	ri, err := s.rootInfo(ctx, r.RootDSE)
	if err != nil {
		return err
	}
	if !sameNC(nearestNC(ri.ncs, dn), nearestNC(ri.ncs, s.cfg.LDAP.baseDN)) {
		return reject("base_dn_other_naming_context")
	}
	return nil
}

// Lockout policy sources and states (status, doctor).
const (
	// PolicyDomain: the domain's lockout policy was read and applies.
	PolicyDomain = "domain"
	// PolicyUnreadable: Active Directory, but the domain head's lockout
	// attributes could not be read; auth settings apply unchanged.
	PolicyUnreadable = "unreadable"
	// PolicyNotAD: not an Active Directory; auth settings apply unchanged.
	PolicyNotAD = "not_active_directory"
	// PolicyUnknown: not read yet (no directory contact so far).
	PolicyUnknown = "unknown"
)

// LockoutPolicy is an Active Directory account lockout policy: the domain's
// (lockoutThreshold, lockoutDuration on the head of the naming context that
// holds the base DN) or a fine-grained one (msDS-LockoutThreshold,
// msDS-LockoutDuration on the user's msDS-ResultantPSO).
type LockoutPolicy struct {
	// Threshold is the number of wrong passwords that locks the account; 0
	// means it never locks.
	Threshold int
	// Duration is how long a lock lasts; 0 means until an administrator
	// unlocks the account.
	Duration time.Duration
}

// Budget is the per-user failure budget the throttle applies to one check.
type Budget struct {
	MaxFailures int
	Cooldown    time.Duration
}

// EffectiveBudget is the throttle budget for a user under policy p (nil when
// no policy is known): auth.max_failures, capped at the lockout threshold
// minus 2 (at least 1) so the bridge stops before the directory locks the
// account, and auth.cooldown, which when it was not set explicitly is
// shortened to the directory's lockout duration (at least 1 minute).
func (c *Config) EffectiveBudget(p *LockoutPolicy) Budget {
	b := Budget{MaxFailures: c.Auth.MaxFailures, Cooldown: time.Duration(c.Auth.Cooldown)}
	if p == nil {
		return b
	}
	if p.Threshold > 0 {
		b.MaxFailures = min(b.MaxFailures, max(1, p.Threshold-2))
	}
	if !c.Auth.cooldownSet && p.Duration > 0 {
		b.Cooldown = max(time.Minute, min(b.Cooldown, p.Duration))
	}
	return b
}

// adInterval decodes an Active Directory interval attribute
// (lockoutDuration): a negative count of 100-nanosecond units, or the
// minimum int64 (or 0) for "never" (here: until an administrator unlocks).
func adInterval(v string) (time.Duration, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	switch {
	case err != nil || n > 0:
		return 0, false
	case n == 0 || n == math.MinInt64:
		return 0, true
	case -n > math.MaxInt64/100:
		return 0, true
	default:
		return time.Duration(-n) * 100, true
	}
}

func firstValue(e *ldapconn.Entry, name string) (string, bool) {
	v := values(e, name)
	if len(v) == 0 {
		return "", false
	}
	return string(v[0]), true
}

// parsePolicy reads a threshold and duration attribute pair from e.
func parsePolicy(e *ldapconn.Entry, thresholdAttr, durationAttr string) (*LockoutPolicy, bool) {
	tv, ok := firstValue(e, thresholdAttr)
	if !ok {
		return nil, false
	}
	t, err := strconv.Atoi(strings.TrimSpace(tv))
	if err != nil || t < 0 {
		return nil, false
	}
	p := &LockoutPolicy{Threshold: t}
	if dv, ok := firstValue(e, durationAttr); ok {
		if d, ok := adInterval(dv); ok {
			p.Duration = d
		}
	}
	return p, true
}

// errPolicyUnreadable: the lockout attributes could not be read.
var errPolicyUnreadable = errors.New("bridge: lockout policy unreadable")

func readEntry(ctx context.Context, sess ldapconn.Session, dn string, attrs []string) (*ldapconn.Entry, error) {
	entries, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: dn, Scope: ldapconn.ScopeBase, Filter: "(objectClass=*)", Attributes: attrs, PageSize: 1, MaxBytes: verifyEntryMaxSize,
	}, 1)
	if err != nil {
		return nil, err
	}
	if len(entries) != 1 {
		return nil, errPolicyUnreadable
	}
	return &entries[0], nil
}

// readDomainPolicy reads the lockout policy from the head of the naming
// context that holds the configured base DN. It is read for the bridge's
// own use and never returned to a caller.
func (s *Server) readDomainPolicy(ctx context.Context, sess ldapconn.Session, ri *rootInfo) (*LockoutPolicy, error) {
	head := nearestNC(ri.ncs, s.cfg.LDAP.baseDN)
	if head == nil {
		return nil, errPolicyUnreadable
	}
	e, err := readEntry(ctx, sess, head.String(), []string{"lockoutThreshold", "lockoutDuration"})
	if err != nil {
		return nil, err
	}
	p, ok := parsePolicy(e, "lockoutThreshold", "lockoutDuration")
	if !ok {
		return nil, errPolicyUnreadable
	}
	return p, nil
}

// policyCache holds the domain policy and the fine-grained policies read so
// far (by lower-case PSO DN; nil value: unreadable, so the domain policy
// applies).
type policyCache struct {
	state  string
	domain *LockoutPolicy
	at     time.Time
	pso    map[string]*LockoutPolicy
	psoAt  map[string]time.Time
}

// domainPolicy returns the domain lockout policy and its state, reading it
// on sess when it was never read or is older than policyTTL, and
// reports a change to the Reporter.
func (s *Server) domainPolicy(ctx context.Context, sess ldapconn.Session, ri *rootInfo) (*LockoutPolicy, string) {
	s.infoMu.Lock()
	pc := s.policy
	fresh := pc.state != PolicyUnknown && s.now().Sub(pc.at) < policyTTL
	s.infoMu.Unlock()
	if fresh {
		return pc.domain, pc.state
	}
	var p *LockoutPolicy
	state := PolicyNotAD
	if ri != nil && ri.kind == KindActiveDirectory {
		var err error
		if p, err = s.readDomainPolicy(ctx, sess, ri); err != nil {
			p, state = nil, PolicyUnreadable
		} else {
			state = PolicyDomain
		}
	}
	if ri == nil {
		state = PolicyUnknown
	}
	s.infoMu.Lock()
	s.policy.domain, s.policy.state, s.policy.at = p, state, s.now()
	s.policy.pso, s.policy.psoAt = map[string]*LockoutPolicy{}, map[string]time.Time{}
	s.infoMu.Unlock()
	s.reportPolicy(p, state)
	return p, state
}

// psoPolicy returns the fine-grained policy dn (msDS-LockoutThreshold and
// msDS-LockoutDuration), nil when it cannot be read.
func (s *Server) psoPolicy(ctx context.Context, sess ldapconn.Session, dn string) *LockoutPolicy {
	key := strings.ToLower(dn)
	s.infoMu.Lock()
	p, known := s.policy.pso[key]
	at := s.policy.psoAt[key]
	s.infoMu.Unlock()
	if known && s.now().Sub(at) < policyTTL {
		return p
	}
	p = nil
	if e, err := readEntry(ctx, sess, dn, []string{"msDS-LockoutThreshold", "msDS-LockoutDuration"}); err == nil {
		p, _ = parsePolicy(e, "msDS-LockoutThreshold", "msDS-LockoutDuration")
	}
	if p == nil {
		s.log.Warn("bridge_lockout_pso_unreadable")
	}
	s.infoMu.Lock()
	if s.policy.pso != nil && len(s.policy.pso) < throttleCapacity {
		s.policy.pso[key], s.policy.psoAt[key] = p, s.now()
	}
	s.infoMu.Unlock()
	return p
}

// userBudget is the failure budget for one user: under the user's
// fine-grained policy when psoDN names one the service account can read,
// otherwise under the domain policy (or the auth settings alone).
func (s *Server) userBudget(ctx context.Context, sess ldapconn.Session, ri *rootInfo, psoDN string) Budget {
	p, _ := s.domainPolicy(ctx, sess, ri)
	if psoDN != "" {
		if pp := s.psoPolicy(ctx, sess, psoDN); pp != nil {
			p = pp
		}
	}
	return s.cfg.EffectiveBudget(p)
}

func (s *Server) reportPolicy(p *LockoutPolicy, state string) {
	b := s.cfg.EffectiveBudget(p)
	threshold, duration := -1, -1
	if p != nil {
		threshold, duration = p.Threshold, int(p.Duration/time.Second)
	}
	s.report.BridgeLockoutPolicy(state, threshold, duration, s.cfg.Auth.MaxFailures, b.MaxFailures, int(b.Cooldown/time.Second))
	s.log.Info("bridge_lockout_policy", "policy", state, "lockout_threshold", threshold,
		"configured_max_failures", s.cfg.Auth.MaxFailures, "effective_max_failures", b.MaxFailures,
		"effective_cooldown_seconds", int(b.Cooldown/time.Second))
}

// Prime reads the rootDSE and the domain lockout policy once, so status and
// the throttle have them before the first sign-in. Failures are logged and
// retried on the next credential check.
func (s *Server) Prime(ctx context.Context) {
	if s.cred == nil {
		return
	}
	sess, err := s.cred.OpenSession(ctx)
	if err != nil {
		s.log.Warn("bridge_prime_failed", "error_kind", errorKind(err))
		return
	}
	defer sess.Close()
	ri, err := s.rootInfo(ctx, sess.RootDSE)
	if err != nil {
		s.log.Warn("bridge_prime_failed", "error_kind", errorKind(err))
		return
	}
	s.domainPolicy(ctx, sess, ri)
}

// ReadLockoutPolicy reads the directory's domain lockout policy with sess
// (for doctor). It returns the policy state (PolicyDomain, PolicyNotAD or
// PolicyUnreadable) and, for PolicyDomain, the policy.
func ReadLockoutPolicy(ctx context.Context, cfg *Config, sess ldapconn.Session) (*LockoutPolicy, string, error) {
	e, err := sess.RootDSE(ctx, rootDSEAttributes)
	if err != nil {
		return nil, PolicyUnknown, err
	}
	ri := parseRootDSE(e, time.Now())
	if ri.kind != KindActiveDirectory {
		return nil, PolicyNotAD, nil
	}
	s := &Server{cfg: cfg}
	p, err := s.readDomainPolicy(ctx, sess, ri)
	if err != nil {
		return nil, PolicyUnreadable, nil
	}
	return p, PolicyDomain, nil
}
