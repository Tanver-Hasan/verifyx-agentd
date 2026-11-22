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
}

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
	RetryAfterSeconds int
}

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
	MaxConcurrent      int
	RatePerMinute      int
	PreviousKeyGrace   time.Duration
}

// VerifySettings returns the configuration in force.
func (c *Config) VerifySettings() VerifySettings {
	return VerifySettings{
		Enabled:         len(c.LoginAttributes) > 0,
		LoginAttributes: append([]string(nil), c.LoginAttributes...), UserFilter: c.UserFilter,
		DefaultAttributes: append([]string(nil), c.DefaultAttributes...), GroupNameAttribute: c.GroupNameAttribute,
		NestedGroupLimit: c.NestedGroupLimit, MaxFailures: c.Auth.MaxFailures,
		FailureWindow: time.Duration(c.Auth.FailureWindow), Cooldown: time.Duration(c.Auth.Cooldown),
		MaxConcurrent: c.Auth.MaxConcurrent, RatePerMinute: c.Auth.RatePerMinute,
		PreviousKeyGrace: time.Duration(c.HPKE.PreviousKeyGrace),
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
	s.report.BridgeAuthentication(res.Result)
	// The one event per completed check: result code, duration, whether a
	// user was found, directory kind. Never the login, DN, password,
	// ciphertext or attributes.
	log.Info("bridge_verify_credentials",
		"result", res.Result,
		"duration_ms", s.now().Sub(start).Milliseconds(),
		"user_found", res.UserFound,
		"directory_kind", res.DirectoryKind,
	)
	return res, nil
}

func (s *Server) verify(ctx context.Context, n normalizedVerify, password []byte) *VerifyResult {
	res := &VerifyResult{Result: ResultDirectoryDown, DirectoryKind: KindUnknown}
	sess, err := s.cred.OpenSession(ctx)
	if err != nil {
		return res
	}
	defer sess.Close()
	res.DirectoryKind = s.directoryKind(ctx, sess)

	dn, err := s.findUser(ctx, sess, n)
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

	key := s.throttle.key(dn)
	if wait, ok := s.throttle.begin(key); !ok {
		res.Result = ResultThrottled
		res.RetryAfterSeconds = max(1, int((wait+time.Second-1)/time.Second))
		return res
	}
	bindErr := s.cred.BindUser(ctx, dn, password)
	var verified bool
	res.Result, verified = mapBindResult(bindErr, res.DirectoryKind)
	// A proven password clears the user's failure count like a success.
	s.throttle.end(key, res.Result == ResultInvalidCredentials, verified)
	if res.Result != ResultOK {
		res.PasswordVerified = verified
		return res
	}

	user, raw, err := s.readUser(ctx, sess, dn, n)
	if err != nil {
		res.Result = ResultDirectoryDown
		return res
	}
	res.User = user
	if n.groups != GroupsNone {
		res.GroupsRequested = true
		groups, truncated, fallback, err := s.readGroups(ctx, sess, dn, raw, n.groups, res.DirectoryKind)
		if err != nil {
			res.Result = ResultDirectoryDown
			res.User = nil
			return res
		}
		res.Groups, res.GroupsTruncated, res.GroupsFallback = groups, truncated, fallback
	}
	res.PasswordVerified = true
	return res
}

var (
	errUserNotFound  = errors.New("not found")
	errUserAmbiguous = errors.New("ambiguous")
)

// directoryKind reads the rootDSE once and caches the answer.
func (s *Server) directoryKind(ctx context.Context, sess ldapconn.Session) string {
	s.kindMu.Lock()
	k := s.kind
	s.kindMu.Unlock()
	if k != "" {
		return k
	}
	e, err := sess.RootDSE(ctx, []string{"supportedCapabilities"})
	if err != nil {
		return KindUnknown
	}
	k = KindLDAP
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, "supportedCapabilities") {
			for _, v := range a.Values {
				if string(v) == adCapabilityOID {
					k = KindActiveDirectory
				}
			}
		}
	}
	s.kindMu.Lock()
	s.kind = k
	s.kindMu.Unlock()
	return k
}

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

// findUser returns the DN of the one user whose login attributes match.
// Any of the login attributes may match; two or more distinct entries are
// ambiguous and the bridge never binds to the first of several.
func (s *Server) findUser(ctx context.Context, sess ldapconn.Session, n normalizedVerify) (string, error) {
	filter, err := s.userSearchFilter(n)
	if err != nil {
		return "", errUserNotFound
	}
	entries, truncated, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: filter,
		Attributes: []string{"1.1"}, PageSize: 2, MaxBytes: verifyEntryMaxSize,
	}, 1)
	switch {
	case err != nil:
		return "", err
	case truncated:
		return "", errUserAmbiguous
	case len(entries) == 0 || entries[0].DN == "":
		return "", errUserNotFound
	}
	return entries[0].DN, nil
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
// password_verified is true only where a primary source says the answer is
// given after the password was validated; otherwise it is false (fail
// safe: the Worker then treats the outcome like a wrong password).
//
// Active Directory: every sub-code is false. [MS-APDS] section 3.1.5
// ("Message Processing Events and Sequencing Rules",
// https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-apds/f47e40e1-b9ca-47e2-b139-15a1e96b0e72)
// lists the account-status checks (disabled 533, account expired 701,
// locked out 775, logon hours 530, password expired 532, must change 773)
// before "The DC attempts to validate the request" and does not say they
// are reached only with a valid password; logon workstation (531) is not in
// that list. Microsoft documents no ordering for LDAP simple bind. The
// common observation that 530, 531, 532, 533, 701 and 773 appear only with
// the right password is not from a primary source, so it is not relied on.
// 52e is a wrong password, 525 an unknown user and 775 is returned
// regardless of the password: all false by meaning.
//
// Other directories (draft-behera-ldap-password-policy-10,
// https://datatracker.ietf.org/doc/html/draft-behera-ldap-password-policy-10):
// passwordExpired is sent only in section 8.1.2.3.2, under 8.1.2 "If the
// validation operation indicates that the password validated": true.
// changeAfterReset (8.1.2.2) is sent with a successful bind after the
// password validated: true, result must_change_password. accountLocked
// (8.1.1, 8.1.3.2) is sent before or instead of validation: false.
func mapBindResult(err error, kind string) (string, bool) {
	if err == nil {
		return ResultOK, true
	}
	var be *ldapconn.BindError
	if !errors.As(err, &be) {
		return ResultDirectoryDown, false
	}
	if kind == KindActiveDirectory {
		if m := adSubCode.FindStringSubmatch(be.Diagnostic); m != nil {
			switch strings.ToLower(m[1]) {
			case "525":
				return ResultNotFound, false
			case "52e":
				return ResultInvalidCredentials, false
			case "530", "531":
				return ResultLogonNotPermitted, false
			case "532":
				return ResultPasswordExpired, false
			case "533":
				return ResultAccountDisabled, false
			case "701":
				return ResultAccountExpired, false
			case "773":
				return ResultMustChangePassword, false
			case "775":
				return ResultAccountLocked, false
			}
		}
	} else {
		switch be.PasswordPolicy {
		case ldapconn.PPolicyChangeAfterReset:
			return ResultMustChangePassword, true
		case ldapconn.PPolicyPasswordExpired:
			if be.Code != 0 {
				return ResultPasswordExpired, true
			}
		case ldapconn.PPolicyAccountLocked:
			if be.Code != 0 {
				return ResultAccountLocked, false
			}
		}
	}
	switch be.Code {
	case ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication:
		return ResultInvalidCredentials, false
	case ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultConstraintViolation:
		return ResultLogonNotPermitted, false
	case ldap.LDAPResultNoSuchObject:
		return ResultNotFound, false
	default:
		return ResultDirectoryDown, false
	}
}

// internalUserAttributes are read for group resolution and identity even
// when they are not requested; they are returned only if requested and
// allow-listed.
var internalUserAttributes = []string{"objectGUID", "entryUUID", "memberOf", "primaryGroupID", "objectSid"}

func (s *Server) readUser(ctx context.Context, sess ldapconn.Session, dn string, n normalizedVerify) (*VerifyUser, *ldapconn.Entry, error) {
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
	return &VerifyUser{DN: e.DN, ObjectGUID: entryUUID(e), Attributes: f.Attributes}, &e, nil
}

// entryUUID is objectGUID (AD) as a UUID, or entryUUID (RFC 4530).
func entryUUID(e ldapconn.Entry) string {
	for _, a := range e.Attributes {
		if len(a.Values) == 0 {
			continue
		}
		switch strings.ToLower(a.Name) {
		case "objectguid":
			if u, err := ldapconn.GUIDToUUID(a.Values[0]); err == nil {
				return u
			}
		case "entryuuid":
			return string(a.Values[0])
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

func (s *Server) toGroup(e ldapconn.Entry) VerifyGroup {
	g := VerifyGroup{DN: e.DN, ObjectGUID: entryUUID(e)}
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
// the user through LDAP_MATCHING_RULE_IN_CHAIN, plus the primary group. The
// primary group's own nesting is not expanded (AD's chain rule does not
// follow primaryGroupID). Other directories fall back to direct.
func (s *Server) readGroups(ctx context.Context, sess ldapconn.Session, dn string, user *ldapconn.Entry, mode, kind string) ([]VerifyGroup, bool, string, error) {
	limit := s.cfg.NestedGroupLimit
	fallback := ""
	if mode == GroupsNested && kind != KindActiveDirectory {
		mode, fallback = GroupsDirect, GroupsDirect
	}
	escDN := ldap.EscapeFilter(dn)
	filter := "(member=" + escDN + ")"
	if mode == GroupsNested {
		filter = "(member:" + ruleInChain + ":=" + escDN + ")"
	}
	found, truncated, err := sess.SearchAll(ctx, s.groupRequest(filter), limit)
	if err != nil {
		return nil, false, "", err
	}
	out := make([]VerifyGroup, 0, len(found))
	seen := map[string]bool{}
	add := func(g VerifyGroup) {
		k := strings.ToLower(g.DN)
		if seen[k] {
			return
		}
		if len(out) >= limit {
			truncated = true
			return
		}
		seen[k] = true
		out = append(out, g)
	}
	for _, e := range found {
		add(s.toGroup(e))
	}
	memberOf, moreMemberOf, err := s.allValues(ctx, sess, dn, user, "memberOf", limit)
	if err != nil {
		return nil, false, "", err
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
						add(s.toGroup(g[0]))
					} else if err != nil {
						return nil, false, "", err
					}
				}
			}
		}
	}
	return out, truncated, fallback, nil
}
