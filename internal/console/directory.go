package console

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

const (
	defaultTestFilter = "(objectClass=*)"
	testPageSize      = 100
	shownEntries      = 5
	maxFilterInput    = 4096
	certWarnDays      = 30
)

type resultView struct {
	Kind    string // "test" or "lookup"
	Count   int
	More    bool
	Entries []bridge.QueryEntry
	Groups  []string
	// Lookup steps.
	Filter string
}

type certView struct {
	At       string
	Err      string
	Subject  string
	Issuer   string
	Expires  string
	DaysLeft int
	Expired  bool
	Soon     bool
	Version  string
}

type directoryView struct {
	Server          card
	Reach           card
	Account         card
	Lockout         card
	Cert            *certView
	AllowedAttrs    []string
	LoginAttributes []string
	Filter          string
	Scope           string
	LookupAttribute string
	LookupValue     string
	Result          *resultView
	Error           string
}

var directoryKindWords = map[string]string{
	bridge.KindActiveDirectory: "Active Directory",
	bridge.KindLDAP:            "LDAP (not Active Directory)",
	"":                         "not read yet (read on the first search or sign-in)",
}

var ldapErrorWords = map[string]string{
	"bind_failed": "the directory answered but refused the service account",
	"unavailable": "the directory could not be reached over TLS",
	"other":       "the check failed for another reason; run the diagnostics",
}

var lockoutPolicyWords = map[string]string{
	bridge.PolicyDomain:     "the domain's lockout policy, read from the directory",
	bridge.PolicyNotAD:      "none read: not Active Directory, so the configured limit applies",
	bridge.PolicyUnreadable: "could not be read: the configured limit applies; keep it below the directory's lockout threshold",
	bridge.PolicyUnknown:    "not read yet (read at start and every 5 minutes on the sign-in path)",
}

func (s *Server) directoryView() directoryView {
	d := s.deps.Directory
	cfg := d.Effective()
	snap := s.deps.Status.Snapshot()
	b := snap.Bridge
	v := directoryView{LoginAttributes: d.LoginAttributes(), Filter: defaultTestFilter, Scope: "sub", AllowedAttrs: cfg.LDAP.AllowedAttributes}
	host := ""
	if u, err := url.Parse(cfg.LDAP.URL); err == nil {
		host = u.Host
	}
	if len(v.LoginAttributes) > 0 {
		v.LookupAttribute = v.LoginAttributes[0]
	}
	tls := "LDAPS"
	if cfg.LDAP.TLSMode != "ldaps" {
		tls = "LDAP with StartTLS"
	}
	kind := directoryKindWords[b.DirectoryKind]
	if kind == "" {
		kind = b.DirectoryKind
	}
	ncs := "not read yet"
	if b.DirectoryInfoAt != nil {
		ncs = strconv.Itoa(b.NamingContexts) + " (read " + when(b.DirectoryInfoAt) + ")"
	}
	v.Server = card{ID: "server-h", Name: "Directory server", Rows: []row{
		{"Server", host},
		{"Directory type", kind},
		{"TLS", tls},
		{"Certificate checked for", cfg.LDAP.ServerName},
		{"Base DN", cfg.LDAP.BaseDN + " (every search stays under it)"},
		{"Naming contexts published", ncs},
		{"Open paged searches", strconv.Itoa(b.OpenCursors)},
	}}

	switch {
	case b.LDAPReachable == nil:
		v.Reach = card{ID: "reach-h", Name: "Reachability", State: "off", Rows: []row{
			{"Reachable", "not checked yet"},
			{"When it is checked", "each time VerifyX calls the bridge's health endpoint"},
		}}
	case *b.LDAPReachable:
		v.Reach = card{ID: "reach-h", Name: "Reachability", State: "ok", Rows: []row{
			{"Reachable", "yes"}, {"Last check", when(b.LDAPCheckedAt)},
		}}
	default:
		why := ldapErrorWords[b.LDAPErrorKind]
		if why == "" {
			why = ldapErrorWords["other"]
		}
		v.Reach = card{ID: "reach-h", Name: "Reachability", State: "bad", Rows: []row{
			{"Reachable", "no: " + why}, {"Last check", when(b.LDAPCheckedAt)},
		}}
	}
	v.Reach = badge(v.Reach)

	acct := card{ID: "account-h", Name: "Service account", Rows: []row{
		{"Bind DN", cfg.LDAP.BindDN},
		{"Password from", cfg.LDAP.BindPasswordSource},
	}}
	switch {
	case b.LDAPReachable == nil:
		acct.State, acct.Word = "off", "Not checked yet"
		acct.Rows = append(acct.Rows, row{"Last bind", "not checked yet"})
	case *b.LDAPReachable:
		acct.State, acct.Word = "ok", "Accepted"
		acct.Rows = append(acct.Rows, row{"Last bind", "accepted at " + when(b.LDAPCheckedAt)})
	case b.LDAPErrorKind == "bind_failed":
		acct.State, acct.Word = "bad", "Refused"
		acct.Rows = append(acct.Rows, row{"Last bind", "refused at " + when(b.LDAPCheckedAt) + ": check the bind DN, the password, and whether the account is disabled, locked or expired"})
	default:
		acct.State, acct.Word = "off", "Not tested"
		acct.Rows = append(acct.Rows, row{"Last bind", "not tested: the directory was not reachable at " + when(b.LDAPCheckedAt)})
	}
	v.Account = acct

	v.Lockout = lockoutCard(b.Lockout, d.VerifySettings())

	s.mu.Lock()
	lc := s.lastCert
	s.mu.Unlock()
	if lc != nil {
		cv := &certView{At: at(lc.At), Err: lc.Err}
		if lc.Info != nil {
			cv.Subject, cv.Issuer, cv.Version = lc.Info.Subject, lc.Info.Issuer, lc.Info.Version
			cv.Expires = at(lc.Info.NotAfter)
			left := lc.Info.NotAfter.Sub(s.now())
			cv.DaysLeft = int(left.Hours() / 24)
			cv.Expired = left <= 0
			cv.Soon = !cv.Expired && left < certWarnDays*24*time.Hour
		}
		v.Cert = cv
	}
	return v
}

func lockoutCard(l status.Lockout, vs bridge.VerifySettings) card {
	c := card{ID: "lockout-h", Name: "Lockout policy in force"}
	switch l.Policy {
	case bridge.PolicyDomain, bridge.PolicyNotAD:
		c.State = "ok"
		c.Word = "Read"
	case bridge.PolicyUnreadable:
		c.State = "warn"
		c.Word = "Unreadable"
	default:
		c.State = "off"
		c.Word = "Not read yet"
	}
	policy := lockoutPolicyWords[l.Policy]
	if policy == "" {
		policy = l.Policy
	}
	threshold := "unknown"
	if l.DirectoryThreshold != nil {
		threshold = strconv.Itoa(*l.DirectoryThreshold) + " failed attempts"
		if *l.DirectoryThreshold == 0 {
			threshold = "0 (accounts never lock)"
		}
	}
	duration := "unknown"
	if l.DirectoryDurationSeconds != nil {
		duration = (time.Duration(*l.DirectoryDurationSeconds) * time.Second).String()
		if *l.DirectoryDurationSeconds == 0 {
			duration = "until an administrator unlocks the account"
		}
	}
	reduced := "no"
	if l.Reduced {
		reduced = fmt.Sprintf("yes: from %d to %d, to stay at least 2 below the directory's threshold", l.ConfiguredMaxFailures, l.EffectiveMaxFailures)
	}
	cooldownSource := "set in the bridge config (auth.cooldown)"
	if !vs.CooldownSet {
		cooldownSource = "default; shortened to the directory's lockout duration when that is shorter"
	}
	c.Rows = []row{
		{"Policy source", policy},
		{"Directory lockout threshold", threshold},
		{"Directory lockout duration", duration},
		{"Configured failures before pause", strconv.Itoa(l.ConfiguredMaxFailures)},
		{"Failures before pause, in force", strconv.Itoa(l.EffectiveMaxFailures)},
		{"Reduced to protect accounts", reduced},
		{"Pause (cool-down) in force", (time.Duration(l.EffectiveCooldownSeconds) * time.Second).String() + " (" + cooldownSource + ")"},
		{"Policy read", when(l.ReadAt)},
		{"Fine-grained policies", "On Active Directory, a user with a readable fine-grained password policy (msDS-ResultantPSO) gets the budget from that policy instead."},
	}
	return c
}

func (s *Server) handleDirectoryPage(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off",
			"Start the agent with --bridge-config to enable the directory bridge and this page.")
		return
	}
	p := s.basePage(sess, "Directory", "directory")
	if m := r.URL.Query().Get("m"); m != "" {
		switch m {
		case "cert-limited":
			p.Notice, p.NoticeBad = "The certificate was read less than 10 seconds ago. Wait a moment and try again.", true
		default:
			s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the directory page without parameters.")
			return
		}
	}
	p.Body = s.directoryView()
	s.render(w, http.StatusOK, "directory", p)
}

// failureMessages explains search refusals and directory errors.
var failureMessages = map[string]string{
	"filter_attribute_not_allowed":       "The filter uses an attribute that is not on the allow-list (ldap.allowed_attributes in the bridge config).",
	"attribute_not_allowed":              "An attribute is not on the allow-list (ldap.allowed_attributes in the bridge config).",
	"malformed_filter":                   "The filter is not a valid LDAP filter. Use the RFC 4515 form, for example (objectClass=user).",
	"bad_filter_length":                  "Enter a filter of at most 4096 characters.",
	"filter_too_complex":                 "The filter has too many parts. Simplify it.",
	"matching_rule_not_allowed":          "The filter uses a matching rule the bridge does not allow.",
	"dn_attributes_not_allowed":          "The filter uses :dn:, which the bridge does not allow.",
	"extensible_match_without_attribute": "An extensible match in the filter must name an attribute.",
	"bad_scope":                          "Choose a scope: base, one level or subtree.",
	"lookup_attribute_not_allowed":       "Choose a sign-in attribute from the list.",
	"bad_lookup_value":                   "Enter a value of 1 to 256 characters.",
	"page_size_out_of_range":             "The page size is outside the bridge's limit.",
	"unavailable":                        "The directory could not be reached. Run the diagnostics to see whether TCP, TLS or the bind fails.",
	"bind_failed":                        "The directory rejected the service account. Check ldap.bind_dn and the bind password.",
	"result_too_large":                   "The result is larger than the bridge returns in one page. Narrow the filter.",
	"search_failed":                      "The directory refused the search. Check that the base DN exists and the service account may read it.",
}

func failureMessage(code string) string {
	if m, ok := failureMessages[code]; ok {
		return m
	}
	return "The search was refused (" + code + ")."
}

// oneField returns the single value of a form field, or "" and false when
// it is missing or repeated.
func oneField(r *http.Request, name string) (string, bool) {
	v := r.PostForm[name]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

var scopes = map[string]bool{"base": true, "one": true, "sub": true}

func (s *Server) handleDirectoryTest(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off", "Start the agent with --bridge-config to use this tool.")
		return
	}
	v := s.directoryView()
	filter, ok1 := oneField(r, "filter")
	scope, ok2 := oneField(r, "scope")
	filter = strings.TrimSpace(filter)
	v.Filter, v.Scope = filter, scope
	p := s.basePage(sess, "Directory", "directory")
	if !ok1 || !ok2 || filter == "" || len(filter) > maxFilterInput || !scopes[scope] {
		s.action("directory_test", "invalid_input")
		v.Error = "Enter a filter (at most 4096 characters) and choose a scope."
		p.Body = v
		s.render(w, http.StatusBadRequest, "directory", p)
		return
	}
	if !s.dirLimit.allow(s.now()) {
		s.action("directory_test", "rate_limited")
		v.Error = "Too many directory queries in the last minute. Wait a moment and try again."
		p.Body = v
		s.render(w, http.StatusTooManyRequests, "directory", p)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimout)
	defer cancel()
	maxPage := s.deps.Directory.Effective().MaxPageSize
	res, err := s.deps.Directory.Query(ctx, bridge.Query{Scope: scope, Filter: filter, PageSize: min(testPageSize, maxPage)})
	if err != nil {
		code := bridge.QueryFailure(err)
		outcome := "failed"
		st := http.StatusBadGateway
		if bridge.IsRejected(err) {
			outcome, st = "rejected", http.StatusBadRequest
		}
		s.action("directory_test", outcome)
		v.Error = failureMessage(code)
		p.Body = v
		s.render(w, st, "directory", p)
		return
	}
	s.action("directory_test", "ok")
	shown := res.Entries
	if len(shown) > shownEntries {
		shown = shown[:shownEntries]
	}
	v.Result = &resultView{Kind: "test", Count: len(res.Entries), More: res.More, Entries: shown}
	p.Body = v
	s.render(w, http.StatusOK, "directory", p)
}

func (s *Server) handleDirectoryLookup(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off", "Start the agent with --bridge-config to use this tool.")
		return
	}
	v := s.directoryView()
	attr, ok1 := oneField(r, "attribute")
	value, ok2 := oneField(r, "value")
	v.LookupAttribute = attr
	p := s.basePage(sess, "Directory", "directory")
	allowed := false
	for _, a := range v.LoginAttributes {
		allowed = allowed || a == attr
	}
	if !ok1 || !ok2 || !allowed || value == "" || len(value) > 256 {
		s.action("directory_lookup", "invalid_input")
		v.Error = "Choose a sign-in attribute and enter a value of 1 to 256 characters."
		p.Body = v
		s.render(w, http.StatusBadRequest, "directory", p)
		return
	}
	v.LookupValue = value
	if !s.dirLimit.allow(s.now()) {
		s.action("directory_lookup", "rate_limited")
		v.Error = "Too many directory queries in the last minute. Wait a moment and try again."
		p.Body = v
		s.render(w, http.StatusTooManyRequests, "directory", p)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimout)
	defer cancel()
	res, err := s.deps.Directory.Lookup(ctx, attr, value)
	if err != nil {
		outcome, st := "failed", http.StatusBadGateway
		if bridge.IsRejected(err) {
			outcome, st = "rejected", http.StatusBadRequest
		}
		s.action("directory_lookup", outcome)
		v.Error = failureMessage(bridge.QueryFailure(err))
		p.Body = v
		s.render(w, st, "directory", p)
		return
	}
	s.action("directory_lookup", "ok")
	rv := &resultView{Kind: "lookup", Count: len(res.Entries), More: res.More}
	// Shown to this session only, like the value typed above; never logged.
	if f, err := s.deps.Directory.LookupFilter(attr, value); err == nil {
		rv.Filter = f
	}
	if len(res.Entries) > 0 {
		rv.Entries = res.Entries[:1]
		for _, a := range res.Entries[0].Attributes {
			if strings.EqualFold(a.Name, "memberOf") || strings.HasPrefix(strings.ToLower(a.Name), "memberof;") {
				rv.Groups = append(rv.Groups, a.Values...)
			}
		}
	}
	v.Result = rv
	p.Body = v
	s.render(w, http.StatusOK, "directory", p)
}

func (s *Server) handleDirectoryCertificate(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off", "Start the agent with --bridge-config to use this tool.")
		return
	}
	if !s.certLimit.allow(s.now()) {
		s.action("directory_certificate", "rate_limited")
		seeOther(w, r, "/directory", url.Values{"m": {"cert-limited"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimout)
	defer cancel()
	info, err := s.deps.Directory.ProbeTLS(ctx)
	res := &certResult{At: s.now(), Info: info}
	outcome := "ok"
	if err != nil {
		outcome = "failed"
		res.Info = nil
		res.Err = "The TLS connection failed. Check ldap.ca_file and ldap.server_name, then run the diagnostics for detail."
	}
	s.mu.Lock()
	s.lastCert = res
	s.mu.Unlock()
	s.action("directory_certificate", outcome)
	seeOther(w, r, "/directory", nil)
}
