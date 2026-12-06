package bridge

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/accountref"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

// Verification results (the "result" member of the response).
const (
	ResultOK                 = "ok"
	ResultInvalidCredentials = "invalid_credentials"
	ResultNotFound           = "not_found"
	ResultAmbiguous          = "ambiguous"
	ResultAccountDisabled    = "account_disabled"
	ResultAccountLocked      = "account_locked"
	ResultPasswordExpired    = "password_expired"
	ResultMustChangePassword = "must_change_password"
	ResultAccountExpired     = "account_expired"
	ResultLogonNotPermitted  = "logon_not_permitted"
	ResultDirectoryDown      = "directory_unavailable"
	ResultThrottled          = "throttled"
)

// VerifyResults is the closed set of results, for counters.
var VerifyResults = []string{
	ResultOK, ResultInvalidCredentials, ResultNotFound, ResultAmbiguous, ResultAccountDisabled,
	ResultAccountLocked, ResultPasswordExpired, ResultMustChangePassword, ResultAccountExpired,
	ResultLogonNotPermitted, ResultDirectoryDown, ResultThrottled,
}

// Directory kinds.
const (
	KindActiveDirectory = "active_directory"
	KindLDAP            = "ldap"
	KindUnknown         = "unknown"
)

// Group modes.
const (
	GroupsNone   = "none"
	GroupsDirect = "direct"
	GroupsNested = "nested"
)

const (
	maxLoginRunes      = 256
	ruleInChain        = "1.2.840.113556.1.4.1941"
	equaliserRDN       = "CN=verifyx-timing-equaliser-7c1e"
	adCapabilityOID    = "1.2.840.113556.1.4.800"
	verifyEntryMaxSize = 1 << 20
)

// Errors from VerifyCredentials that are not authentication outcomes.
var (
	ErrVerifyNotConfigured = errors.New("bridge: credential verification is not configured")
	ErrVerifyRateLimited   = errors.New("bridge: credential verification rate limit reached")
	ErrVerifyBusy          = errors.New("bridge: too many credential verifications in progress")
)

// VerifyRequest is one credential check. Password is overwritten when
// VerifyCredentials returns.
type VerifyRequest struct {
	Login           string
	LoginAttributes []string
	Password        []byte
	Attributes      []string
	Groups          string
}

// VerifyUser is the verified user.
type VerifyUser struct {
	DN         string
	ObjectGUID string
	Attributes map[string]attributeValue
}

// VerifyGroup is one group of the verified user.
type VerifyGroup struct {
	DN         string `json:"dn"`
	ObjectGUID string `json:"object_guid,omitempty"`
	Name       string `json:"name,omitempty"`
	// Primary marks the user's primary group (Active Directory
	// primaryGroupID resolved through objectSid).
	Primary bool `json:"primary,omitempty"`
	// GUIDUnavailable is set when the group's id could not be read (a
	// memberOf value outside the base DN, which the bridge does not read,
	// or a group the service account cannot read): ObjectGUID is then
	// empty. No id is ever made up.
	GUIDUnavailable bool `json:"guid_unavailable,omitempty"`
}

// Group mechanisms (the response's groups_mechanism): how the groups were
// found.
const (
	// MechanismMemberOf: the user's memberOf values (read in full through
	// range retrieval), the groups under the base DN whose member includes
	// the user, and on Active Directory the primary group.
	MechanismMemberOf = "member_of"
	// MechanismInChain: Active Directory LDAP_MATCHING_RULE_IN_CHAIN
	// (member:1.2.840.113556.1.4.1941:=<user DN>) under the base DN, plus
	// memberOf and the primary group.
	MechanismInChain = "in_chain"
	// MechanismDirectFallback: "nested" was asked of a directory that is
	// not Active Directory, so MechanismMemberOf was used instead.
	MechanismDirectFallback = "direct_fallback"
)

// VerifyResult is a completed check.
type VerifyResult struct {
	Result string
	// PasswordVerified is true only when the directory's answer establishes
	// that the supplied password was correct (see mapBindResult). Always
	// true for ok; always false for not_found, ambiguous, throttled and
	// directory_unavailable.
	PasswordVerified  bool
	DirectoryKind     string
	UserFound         bool
	User              *VerifyUser
	Groups            []VerifyGroup // nil unless ok and groups were requested
	GroupsRequested   bool
	GroupsTruncated   bool
	GroupsFallback    string // "direct" when nested was asked of a non-AD directory
	GroupsMechanism   string // one of the Mechanism constants when groups were returned
	RetryAfterSeconds int
	// Cause refines logon_not_permitted on Active Directory with one of the
	// Cause constants ("" when there is nothing to add). It is for the
	// local operator (the credential-check log event's "reason" and
	// "directory verify"); it is not part of the HTTP response.
	Cause string
	// AccountRef is the opaque account reference (package accountref) on
	// the results in accountRefResults, when the bridge has an account
	// reference key and the account's immutable id was readable; ""
	// otherwise. Never logged.
	AccountRef string
}

// accountRefResults are the results that carry account_ref: the account
// was found (resolved to exactly one entry) and the check did not succeed.
// throttled is among them because the throttle answers after the lookup.
// Never ok (the Worker has the user's object_guid then), not_found
// (including AD sub-code 525 after the lookup), ambiguous or
// directory_unavailable.
var accountRefResults = map[string]bool{
	ResultInvalidCredentials: true, ResultAccountDisabled: true, ResultAccountLocked: true,
	ResultPasswordExpired: true, ResultMustChangePassword: true, ResultAccountExpired: true,
	ResultLogonNotPermitted: true, ResultThrottled: true,
}

// Causes of logon_not_permitted on Active Directory (VerifyResult.Cause).
// They name a class of account, never an identity.
const (
	// CauseAccountRestriction: bind sub-code 52f (ERROR_ACCOUNT_RESTRICTION),
	// reported for members of Protected Users, who cannot use the NTLM path
	// a simple bind takes.
	CauseAccountRestriction = "account_restriction"
	// CauseSmartcardRequired: userAccountControl has SMARTCARD_REQUIRED
	// (0x40000); the account's password is random, so no bind was tried.
	CauseSmartcardRequired = "smartcard_required"
	// CauseTooManySIDs: bind sub-code 568 (ERROR_TOO_MANY_CONTEXT_IDS), the
	// user's token would hold too many security ids (group memberships).
	CauseTooManySIDs = "too_many_sids"
	// CauseLogonTypeNotGranted: bind sub-code 569
	// (ERROR_LOGON_TYPE_NOT_GRANTED), the account lacks the logon right
	// (for example "Deny access to this computer from the network").
	CauseLogonTypeNotGranted = "logon_type_not_granted"
)

// uacSmartcardRequired is userAccountControl's SMARTCARD_REQUIRED bit
// ([MS-ADTS] 2.2.16, ADS_UF_SMARTCARD_REQUIRED).
const uacSmartcardRequired = 0x40000

// LoginAttributesConfigured is the configured login attribute list.
func (s *Server) LoginAttributesConfigured() []string {
	return append([]string(nil), s.cfg.LoginAttributes...)
}

// VerifySettings is the verification configuration in force, for display.
type VerifySettings struct {
	Enabled            bool
	LoginAttributes    []string
	UserFilter         string
	DefaultAttributes  []string
	GroupNameAttribute string
	NestedGroupLimit   int
	MaxFailures        int
	FailureWindow      time.Duration
	Cooldown           time.Duration
	// CooldownSet is true when auth.cooldown was set in the file; otherwise
	// the directory's lockout duration may shorten it.
	CooldownSet            bool
	MaxConcurrent          int
	RatePerMinute          int
	PreviousKeyGrace       time.Duration
	TrustAccountStateCodes bool
}

// VerifySettings returns the configuration in force.
func (c *Config) VerifySettings() VerifySettings {
	return VerifySettings{
		Enabled:         len(c.LoginAttributes) > 0,
		LoginAttributes: append([]string(nil), c.LoginAttributes...), UserFilter: c.UserFilter,
		DefaultAttributes: append([]string(nil), c.DefaultAttributes...), GroupNameAttribute: c.GroupNameAttribute,
		NestedGroupLimit: c.NestedGroupLimit, MaxFailures: c.Auth.MaxFailures,
		FailureWindow: time.Duration(c.Auth.FailureWindow), Cooldown: time.Duration(c.Auth.Cooldown),
		CooldownSet:   c.Auth.cooldownSet,
		MaxConcurrent: c.Auth.MaxConcurrent, RatePerMinute: c.Auth.RatePerMinute,
		PreviousKeyGrace:       time.Duration(c.HPKE.PreviousKeyGrace),
		TrustAccountStateCodes: c.LDAP.TrustsAccountStateCodes(),
	}
}

// VerifySettings returns the server's verification configuration.
func (s *Server) VerifySettings() VerifySettings { return s.cfg.VerifySettings() }

type normalizedVerify struct {
	login      string
	loginAttrs []string
	attrs      []string
	requested  map[string]bool
	groups     string
}

func (s *Server) normalizeVerify(req VerifyRequest) (normalizedVerify, error) {
	var n normalizedVerify
	login := strings.TrimSpace(req.Login)
	if login == "" || !utf8.ValidString(login) || utf8.RuneCountInString(login) > maxLoginRunes {
		return n, reject("bad_login")
	}
	for _, r := range login {
		if unicode.IsControl(r) {
			return n, reject("bad_login")
		}
	}
	n.login = login
	if len(req.LoginAttributes) == 0 {
		n.loginAttrs = s.cfg.LoginAttributes
	} else {
		if len(req.LoginAttributes) > len(s.cfg.LoginAttributes) {
			return n, reject("login_attribute_not_allowed")
		}
		for _, a := range req.LoginAttributes {
			found := ""
			for _, c := range s.cfg.LoginAttributes {
				if strings.EqualFold(a, c) {
					found = c
				}
			}
			if found == "" {
				return n, reject("login_attribute_not_allowed")
			}
			n.loginAttrs = append(n.loginAttrs, found)
		}
	}
	if len(req.Password) == 0 {
		return n, reject("empty_password")
	}
	if len(req.Password) > 1024 || !utf8.Valid(req.Password) {
		return n, reject("bad_password")
	}
	names := req.Attributes
	if names == nil {
		names = s.cfg.DefaultAttributes
	}
	if len(names) > maxAttributes {
		return n, reject("too_many_attributes")
	}
	n.requested = map[string]bool{}
	for _, a := range names {
		if isNeverReturned(a) {
			return n, reject("attribute_not_allowed")
		}
		canonical, ok := s.allow[strings.ToLower(a)]
		if !ok {
			return n, reject("attribute_not_allowed")
		}
		if !n.requested[strings.ToLower(canonical)] {
			n.requested[strings.ToLower(canonical)] = true
			n.attrs = append(n.attrs, canonical)
		}
	}
	switch req.Groups {
	case "":
		n.groups = GroupsDirect
	case GroupsNone, GroupsDirect, GroupsNested:
		n.groups = req.Groups
	default:
		return n, reject("bad_groups")
	}
	return n, nil
}

// VerifyCredentials checks a login and password against the directory: it
// finds the user with the service account, binds as the found entry on a
// separate connection, and on success reads the requested attributes and
// groups with the service account. It returns an error only when the check
// did not run (invalid input, not configured, rate or concurrency limit);
// every completed check, including a directory failure, is a result.
//
// The login, DN, password and attributes are never logged.
func (s *Server) VerifyCredentials(ctx context.Context, req VerifyRequest) (*VerifyResult, error) {
	return s.verifyCredentials(ctx, s.log, req)
}

func (s *Server) verifyCredentials(ctx context.Context, log *slog.Logger, req VerifyRequest) (*VerifyResult, error) {
	defer clear(req.Password)
	if s.cred == nil || len(s.cfg.LoginAttributes) == 0 {
		return nil, ErrVerifyNotConfigured
	}
	n, err := s.normalizeVerify(req)
	if err != nil {
		return nil, err
	}
	release, limited := s.gate.acquire()
	switch limited {
	case "rate_limited":
		return nil, ErrVerifyRateLimited
	case "busy":
		return nil, ErrVerifyBusy
	}
	defer release()
	start := s.now()
	res := s.verify(ctx, n, req.Password)
	s.report.BridgeAuthentication(res.Result, s.now().Sub(start))
	// The one event per completed check: result code, duration, whether a
	// user was found, directory kind. Never the login, DN, password,
	// ciphertext or attributes.
	// "reason" (a Cause constant: a class of account, never an identity)
	// is added only when there is one.
	fields := []any{
		"result", res.Result,
		"duration_ms", s.now().Sub(start).Milliseconds(),
		"user_found", res.UserFound,
		"directory_kind", res.DirectoryKind,
	}
	if res.Cause != "" {
		fields = append(fields, "reason", res.Cause)
	}
	log.Info("bridge_verify_credentials", fields...)
	return res, nil
}

func (s *Server) verify(ctx context.Context, n normalizedVerify, password []byte) *VerifyResult {
	res := &VerifyResult{Result: ResultDirectoryDown, DirectoryKind: KindUnknown}
	sess, err := s.cred.OpenSession(ctx)
	if err != nil {
		return res
	}
	defer sess.Close()
	ri, err := s.rootInfo(ctx, sess.RootDSE)
	if err == nil {
		res.DirectoryKind = ri.kind
	} else {
		ri = nil
	}

	found, err := s.findUser(ctx, sess, n, res.DirectoryKind)
	dn, psoDN, acctID := found.dn, found.psoDN, found.acctID
	switch {
	case errors.Is(err, errUserNotFound):
		s.equalise(ctx)
		res.Result = ResultNotFound
		return res
	case errors.Is(err, errUserAmbiguous):
		res.Result = ResultAmbiguous
		return res
	case err != nil:
		return res
	}
	res.UserFound = true
	defer func() {
		if s.refs != nil && acctID != "" && accountRefResults[res.Result] {
			res.AccountRef = s.refs.Ref(acctID)
		}
	}()

	// A smart-card-only Active Directory account has a random password, so
	// a password can never sign it in: answer without binding as the user
	// and without touching the failure budget. The equalising bind (a
	// non-existent DN, a random password, so no account's counter moves)
	// keeps the cost of this answer like a real bind's (doc.go, "Smart
	// card").
	if found.smartcard {
		s.equalise(ctx)
		res.Result = ResultLogonNotPermitted
		res.Cause = CauseSmartcardRequired
		return res
	}

	// The failure budget follows the directory's lockout policy (the
	// user's fine-grained policy when readable), so the bridge stops before
	// the directory locks the account.
	budget := s.userBudget(ctx, sess, ri, psoDN)
	key := s.throttle.key(dn)
	if wait, ok := s.throttle.begin(key, budget); !ok {
		res.Result = ResultThrottled
		res.RetryAfterSeconds = max(1, int((wait+time.Second-1)/time.Second))
		return res
	}
	bindErr := s.cred.BindUser(ctx, dn, password)
	var verified bool
	res.Result, verified, res.Cause = mapBindResult(bindErr, res.DirectoryKind, s.cfg.LDAP.TrustsAccountStateCodes())
	// Only invalid_credentials counts as a failure: logon_not_permitted
	// (including 52f, 568, 569) did not judge the password wrong.
	// A proven password clears the user's failure count like a success.
	s.throttle.end(key, res.Result == ResultInvalidCredentials, verified, budget)
	if res.Result != ResultOK {
		res.PasswordVerified = verified
		return res
	}

	user, raw, err := s.readUser(ctx, sess, dn, n, res.DirectoryKind)
	if err != nil {
		res.Result = ResultDirectoryDown
		return res
	}
	res.User = user
	if n.groups != GroupsNone {
		res.GroupsRequested = true
		g, err := s.readGroups(ctx, sess, dn, raw, n.groups, res.DirectoryKind)
		if err != nil {
			res.Result = ResultDirectoryDown
			res.User = nil
			return res
		}
		res.Groups, res.GroupsTruncated, res.GroupsFallback, res.GroupsMechanism = g.groups, g.truncated, g.fallback, g.mechanism
	}
	res.PasswordVerified = true
	return res
}

var (
	errUserNotFound  = errors.New("not found")
	errUserAmbiguous = errors.New("ambiguous")
)

// userSearchFilter builds (&<user_filter>(|(attr1=v)(attr2=v)...)) with the
// value escaped by LookupFilter (RFC 4515).
func (s *Server) userSearchFilter(n normalizedVerify) (string, error) {
	var b strings.Builder
	b.WriteString("(&")
	b.WriteString(s.cfg.UserFilter)
	b.WriteString("(|")
	for _, a := range n.loginAttrs {
		f, err := s.lookupFilter(a, n.login, maxLoginRunes*4)
		if err != nil {
			return "", err
		}
		b.WriteString(f)
	}
	b.WriteString("))")
	return b.String(), nil
}

// findUser returns the DN of the one user whose login attributes match,
// on Active Directory the DN of the fine-grained password policy that
// applies to the user (msDS-ResultantPSO, "" when none applies or the
// service account cannot read it), and the user's canonical immutable id
// for account_ref ("" when unreadable; see accountID). Any of the login attributes may match;
// two or more distinct entries are ambiguous and the bridge never binds to
// the first of several.
//
// On Active Directory it also reads userAccountControl, for the bridge's
// own use only (never returned from here, and not required on the
// allow-list): smartcard is true only when the value is readable, a valid
// integer, and has SMARTCARD_REQUIRED. Unreadable or malformed leaves it
// false, so the check proceeds exactly as without it.
func (s *Server) findUser(ctx context.Context, sess ldapconn.Session, n normalizedVerify, kind string) (foundUser, error) {
	filter, err := s.userSearchFilter(n)
	if err != nil {
		return foundUser{}, errUserNotFound
	}
	attrs := []string{"1.1"}
	switch kind {
	case KindActiveDirectory:
		attrs = []string{"msDS-ResultantPSO", "userAccountControl", "objectGUID"}
	case KindLDAP:
		attrs = []string{"entryUUID"}
	}
	entries, truncated, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: filter,
		Attributes: attrs, PageSize: 2, MaxBytes: verifyEntryMaxSize,
	}, 1)
	switch {
	case err != nil:
		return foundUser{}, err
	case truncated:
		return foundUser{}, errUserAmbiguous
	case len(entries) == 0 || entries[0].DN == "":
		return foundUser{}, errUserNotFound
	}
	f := foundUser{dn: entries[0].DN}
	f.psoDN, _ = firstValue(&entries[0], "msDS-ResultantPSO")
	if kind == KindActiveDirectory {
		f.smartcard = smartcardRequired(&entries[0])
	}
	f.acctID = accountID(&entries[0], kind)
	return f, nil
}

// foundUser is the one entry findUser matched.
type foundUser struct {
	dn    string
	psoDN string // "" when none applies or it cannot be read
	// smartcard: Active Directory userAccountControl has SMARTCARD_REQUIRED.
	smartcard bool
	// acctID: the user's canonical immutable id for account_ref (""
	// when unreadable; see accountID).
	acctID string
}

// smartcardRequired reports whether e's userAccountControl (a signed
// 32-bit decimal, as Active Directory writes it) has SMARTCARD_REQUIRED.
// Absent, multi-valued or malformed is false.
func smartcardRequired(e *ldapconn.Entry) bool {
	var vals [][]byte
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, "userAccountControl") {
			vals = append(vals, a.Values...)
		}
	}
	if len(vals) != 1 {
		return false
	}
	v, err := strconv.ParseInt(string(vals[0]), 10, 32)
	if err != nil {
		return false
	}
	return uint32(v)&uacSmartcardRequired != 0
}

// accountID is the canonical immutable id account_ref is derived from
// (package accountref): on Active Directory objectGUID as a lower-case
// UUID, on another directory entryUUID lower-cased. It is "" when the
// directory kind is unknown (the rootDSE was unreadable), so that one
// account never gets references from two different ids, and when the
// attribute is missing, multi-valued or not a UUID.
func accountID(e *ldapconn.Entry, kind string) string {
	switch kind {
	case KindActiveDirectory:
		if v := values(e, "objectGUID"); len(v) == 1 {
			if u, err := ldapconn.GUIDToUUID(v[0]); err == nil {
				return accountref.Canonical(u)
			}
		}
	case KindLDAP:
		if v := values(e, "entryUUID"); len(v) == 1 {
			return accountref.Canonical(string(v[0]))
		}
	}
	return ""
}

// equalise performs a bind with a non-existent DN and a random password on
// a connection of its own, so that a login that matches no user costs the
// same connect, TLS handshake and bind round trip as a wrong password.
func (s *Server) equalise(ctx context.Context) {
	var pw [24]byte
	_, _ = rand.Read(pw[:])
	b := []byte(base64.RawURLEncoding.EncodeToString(pw[:]))
	_ = s.cred.BindUser(ctx, equaliserRDN+","+s.cfg.LDAP.BaseDN, b)
	clear(b)
}

var adSubCode = regexp.MustCompile(`(?i)\bdata ([0-9a-f]{3,8})\b`)

// mapBindResult maps a user bind's outcome to a result code and whether the
// directory's answer establishes that the supplied password was correct
// (password_verified). Active Directory's sub-code in the diagnostic
// message refines result 49; on other directories a draft-behera password
// policy response control refines it.
//
// password_verified is true only where the directory's answer is given
// after the password was validated; otherwise it is false (fail safe: the
// Worker then treats the outcome like a wrong password).
//
// Active Directory (kind KindActiveDirectory, identified by
// LDAP_CAP_ACTIVE_DIRECTORY_OID 1.2.840.113556.1.4.800 in the rootDSE's
// supportedCapabilities; never for another directory), with trust true
// (ldap.trust_account_state_codes, default on): 530 (logon hours), 531
// (workstation), 532 (password expired), 533 (disabled), 701 (account
// expired) and 773 (must change password) are true; 775 (locked), 52e
// (wrong password), 525 (unknown user) and any other code are false.
//
// Evidence and assumption: measured on 2026-11-22 against Windows Server
// 2025 (forest functional level of that release) with direct LDAPS simple
// binds: 530, 531, 532, 533, 701 and 773 were returned only with the
// correct password, a wrong password always gave 52e (also for an unknown
// user bound by UPN), and 775 was returned with any password. Microsoft
// documents what each code means (the Win32 errors behind them:
// ERROR_INVALID_LOGON_HOURS 1328 = 0x530, ERROR_INVALID_WORKSTATION 1329 =
// 0x531, ERROR_PASSWORD_EXPIRED 1330 = 0x532, ERROR_ACCOUNT_DISABLED 1331 =
// 0x533, ERROR_ACCOUNT_EXPIRED 1793 = 0x701, ERROR_PASSWORD_MUST_CHANGE
// 1907 = 0x773, ERROR_ACCOUNT_LOCKED_OUT 1909 = 0x775,
// ERROR_LOGON_FAILURE 1326 = 0x52e, ERROR_NO_SUCH_USER 1317 = 0x525) but
// not, for LDAP simple bind, whether the password is checked first:
// [MS-APDS] section 3.1.5
// (https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-apds/f47e40e1-b9ca-47e2-b139-15a1e96b0e72)
// lists the account checks before "The DC attempts to validate the
// request" without saying whether they run for a wrong password. The rule
// therefore rests on the measured behaviour, is limited to a directory that
// identifies itself as Active Directory, can be turned off with
// ldap.trust_account_state_codes=false (then every AD sub-code is false),
// and should be re-measured on new Windows Server releases.
//
// Other directories (draft-behera-ldap-password-policy-10,
// https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy-10):
// passwordExpired is sent only in section 8.1.2.3.2, under 8.1.2 "If the
// validation operation indicates that the password validated": true.
// changeAfterReset (8.1.2.2) is sent with a successful bind after the
// password validated: true, result must_change_password. accountLocked
// (8.1.1, 8.1.3.2) is sent before or instead of validation: false.
//
// Not measured, false whatever trust says (Active Directory only): 52f
// (ERROR_ACCOUNT_RESTRICTION 1327 = 0x52f), reported for members of
// Protected Users, whose credentials cannot take the NTLM path a simple
// bind uses; 568 (ERROR_TOO_MANY_CONTEXT_IDS 1384 = 0x568); 569
// (ERROR_LOGON_TYPE_NOT_GRANTED 1385 = 0x569). They map to
// logon_not_permitted with a Cause, so they do not count as a wrong
// password in the failure throttle; whether the directory checked the
// password first is not known, so password_verified stays false.
//
// The third value is a Cause constant for logon_not_permitted, or "".
func mapBindResult(err error, kind string, trust bool) (string, bool, string) {
	if err == nil {
		return ResultOK, true, ""
	}
	var be *ldapconn.BindError
	if !errors.As(err, &be) {
		return ResultDirectoryDown, false, ""
	}
	if kind == KindActiveDirectory {
		if m := adSubCode.FindStringSubmatch(be.Diagnostic); m != nil {
			switch strings.ToLower(m[1]) {
			case "525":
				return ResultNotFound, false, ""
			case "52e":
				return ResultInvalidCredentials, false, ""
			case "52f":
				return ResultLogonNotPermitted, false, CauseAccountRestriction
			case "530", "531":
				return ResultLogonNotPermitted, trust, ""
			case "532":
				return ResultPasswordExpired, trust, ""
			case "533":
				return ResultAccountDisabled, trust, ""
			case "568":
				return ResultLogonNotPermitted, false, CauseTooManySIDs
			case "569":
				return ResultLogonNotPermitted, false, CauseLogonTypeNotGranted
			case "701":
				return ResultAccountExpired, trust, ""
			case "773":
				return ResultMustChangePassword, trust, ""
			case "775":
				return ResultAccountLocked, false, ""
			}
		}
	} else {
		switch be.PasswordPolicy {
		case ldapconn.PPolicyChangeAfterReset:
			return ResultMustChangePassword, true, ""
		case ldapconn.PPolicyPasswordExpired:
			if be.Code != 0 {
				return ResultPasswordExpired, true, ""
			}
		case ldapconn.PPolicyAccountLocked:
			if be.Code != 0 {
				return ResultAccountLocked, false, ""
			}
		}
	}
	switch be.Code {
	case ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication:
		return ResultInvalidCredentials, false, ""
	case ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultConstraintViolation:
		return ResultLogonNotPermitted, false, ""
	case ldap.LDAPResultNoSuchObject:
		return ResultNotFound, false, ""
	default:
		return ResultDirectoryDown, false, ""
	}
}

// internalUserAttributes are read for group resolution and identity even
// when they are not requested; they are returned only if requested and
// allow-listed.
var internalUserAttributes = []string{"objectGUID", "entryUUID", "memberOf", "primaryGroupID", "objectSid"}

func (s *Server) readUser(ctx context.Context, sess ldapconn.Session, dn string, n normalizedVerify, kind string) (*VerifyUser, *ldapconn.Entry, error) {
	attrs := append(append([]string(nil), n.attrs...), internalUserAttributes...)
	entries, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: dn, Scope: ldapconn.ScopeBase, Filter: "(objectClass=*)", Attributes: attrs, PageSize: 1, MaxBytes: verifyEntryMaxSize,
	}, 1)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) != 1 {
		return nil, nil, errUserNotFound
	}
	e := entries[0]
	f := s.formatEntry(e, n.requested)
	return &VerifyUser{DN: e.DN, ObjectGUID: entryUUID(e, kind), Attributes: f.Attributes}, &e, nil
}

// entryUUID is the entry's immutable id as a lower-case canonical UUID,
// chosen the same way whatever order the directory returns attributes in:
// objectGUID (16 bytes) when it is present; otherwise, except on Active
// Directory, entryUUID (RFC 4530), lower-cased. Active Directory has no
// entryUUID, so there only objectGUID counts. A value of neither form gives
// "" (no id is ever made up). POST /v1/resolve-groups looks up exactly
// these ids (resolveIDFilter).
func entryUUID(e ldapconn.Entry, kind string) string {
	if v := values(&e, "objectGUID"); len(v) > 0 {
		if u, err := ldapconn.GUIDToUUID(v[0]); err == nil {
			return u
		}
	}
	if kind == KindActiveDirectory {
		return ""
	}
	if v := values(&e, "entryUUID"); len(v) > 0 {
		if u, ok := ldapconn.CanonicalUUID(string(v[0])); ok {
			return u
		}
	}
	return ""
}

func values(e *ldapconn.Entry, name string) [][]byte {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a.Values
		}
	}
	return nil
}

// escapeBytes escapes every byte of a binary value for an LDAP filter.
func escapeBytes(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		fmt.Fprintf(&sb, "\\%02x", c)
	}
	return sb.String()
}

// primaryGroupSID builds the primary group's SID from the user's objectSid
// (domain SID plus the user's RID) and primaryGroupID: the domain SID with
// the last sub-authority replaced by the group's RID.
func primaryGroupSID(userSID []byte, rid uint32) ([]byte, bool) {
	if len(userSID) < 12 || userSID[0] != 1 {
		return nil, false
	}
	count := int(userSID[1])
	if count < 1 || len(userSID) != 8+4*count {
		return nil, false
	}
	out := append([]byte(nil), userSID...)
	binary.LittleEndian.PutUint32(out[len(out)-4:], rid)
	return out, true
}

func (s *Server) groupRequest(filter string) ldapconn.SearchRequest {
	return ldapconn.SearchRequest{
		BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: filter,
		Attributes: []string{"objectGUID", "entryUUID", s.cfg.GroupNameAttribute},
		PageSize:   uint32(min(s.cfg.NestedGroupLimit+1, ldapconn.DefaultSearchAllPage)), MaxBytes: maxResponseBytes / 2,
	}
}

func (s *Server) toGroup(e ldapconn.Entry, kind string) VerifyGroup {
	g := VerifyGroup{DN: e.DN, ObjectGUID: entryUUID(e, kind)}
	if v := values(&e, s.cfg.GroupNameAttribute); len(v) > 0 && utf8.Valid(v[0]) {
		g.Name = string(v[0])
	}
	return g
}

// readGroups resolves the user's groups.
//
// direct: the user's memberOf values, the groups under the base DN whose
// member includes the user (directories without memberOf), and on Active
// Directory the primary group (from primaryGroupID and the domain SID).
// memberOf values outside the base DN are returned with their DN and the
// first RDN's value as name only.
// memberOf is read in full, following Active Directory range retrieval
// (ranges.go) past the 1500-value MaxValRange, up to nested_group_limit.
//
// nested (Active Directory only): every group under the base DN containing
// the user through LDAP_MATCHING_RULE_IN_CHAIN, plus memberOf and the
// primary group. The primary group's own nesting is not expanded (AD's
// chain rule does not follow primaryGroupID). Other directories fall back
// to direct.
//
// Every search is based at the configured base DN, so it stays in that
// base's naming context. memberOf values outside the base DN are never
// read: they are returned with guid_unavailable (and so is any group whose
// id could not be read); the primary group is flagged primary.
func (s *Server) readGroups(ctx context.Context, sess ldapconn.Session, dn string, user *ldapconn.Entry, mode, kind string) (groupsResult, error) {
	limit := s.cfg.NestedGroupLimit
	res := groupsResult{mechanism: MechanismMemberOf}
	switch {
	case mode == GroupsNested && kind != KindActiveDirectory:
		mode, res.fallback, res.mechanism = GroupsDirect, GroupsDirect, MechanismDirectFallback
	case mode == GroupsNested:
		res.mechanism = MechanismInChain
	}
	escDN := ldap.EscapeFilter(dn)
	filter := "(member=" + escDN + ")"
	if mode == GroupsNested {
		filter = "(member:" + ruleInChain + ":=" + escDN + ")"
	}
	found, truncated, err := sess.SearchAll(ctx, s.groupRequest(filter), limit)
	if err != nil {
		return groupsResult{}, err
	}
	out := make([]VerifyGroup, 0, len(found))
	index := map[string]int{}
	add := func(g VerifyGroup) {
		k := strings.ToLower(g.DN)
		if i, ok := index[k]; ok {
			out[i].Primary = out[i].Primary || g.Primary
			return
		}
		if len(out) >= limit {
			truncated = true
			return
		}
		index[k] = len(out)
		out = append(out, g)
	}
	for _, e := range found {
		add(s.toGroup(e, kind))
	}
	memberOf, moreMemberOf, err := s.allValues(ctx, sess, dn, user, "memberOf", limit)
	if err != nil {
		return groupsResult{}, err
	}
	if moreMemberOf {
		truncated = true
	}
	for _, v := range memberOf {
		d, err := ldap.ParseDN(string(v))
		if err != nil || len(d.RDNs) == 0 || len(d.RDNs[0].Attributes) == 0 {
			continue
		}
		add(VerifyGroup{DN: string(v), Name: d.RDNs[0].Attributes[0].Value})
	}
	if kind == KindActiveDirectory {
		pg := values(user, "primaryGroupID")
		sid := values(user, "objectSid")
		if len(pg) == 1 && len(sid) == 1 {
			if rid, err := strconv.ParseUint(string(pg[0]), 10, 32); err == nil {
				if gsid, ok := primaryGroupSID(sid[0], uint32(rid)); ok {
					req := s.groupRequest("(objectSid=" + escapeBytes(gsid) + ")")
					req.PageSize = 2
					if g, _, err := sess.SearchAll(ctx, req, 1); err == nil && len(g) == 1 {
						pgroup := s.toGroup(g[0], kind)
						pgroup.Primary = true
						add(pgroup)
					} else if err != nil {
						return groupsResult{}, err
					}
				}
			}
		}
	}
	for i := range out {
		out[i].GUIDUnavailable = out[i].ObjectGUID == ""
	}
	res.groups, res.truncated = out, truncated
	return res, nil
}

// groupsResult is readGroups' answer.
type groupsResult struct {
	groups    []VerifyGroup
	truncated bool
	fallback  string
	mechanism string
}
