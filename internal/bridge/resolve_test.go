package bridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

// Fixture ids (ldaptest.GUID(n) is 16 bytes of n, so the UUID is n repeated).
const (
	adaUUID      = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1"
	manyUUID     = "e0e0e0e0-e0e0-e0e0-e0e0-e0e0e0e0e0e0"
	staffUUID    = "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1"
	domUsersUUID = "b3b3b3b3-b3b3-b3b3-b3b3-b3b3b3b3b3b3"
	unknownUUID  = "0f0f0f0f-0f0f-0f0f-0f0f-0f0f0f0f0f0f"
)

func (h *verifyHarness) resolve(in testclient.ResolveRequest) (int, testclient.ResolveResult, []byte) {
	h.t.Helper()
	status, body, err := h.client.ResolveGroups(context.Background(), in)
	if err != nil {
		h.t.Fatal(err)
	}
	r, err := testclient.DecodeResolveResult(body)
	if err != nil {
		h.t.Fatalf("decode %q: %v", body, err)
	}
	return status, r, body
}

func (h *verifyHarness) resolveOK(in testclient.ResolveRequest) (testclient.ResolveResult, []byte) {
	h.t.Helper()
	status, r, body := h.resolve(in)
	if status != http.StatusOK {
		h.t.Fatalf("status %d: %s", status, body)
	}
	return r, body
}

func groupSet(r testclient.ResolveResult) map[string]testclient.ResolveGroup {
	out := map[string]testclient.ResolveGroup{}
	for _, g := range r.Groups {
		out[strings.ToLower(g.DN)] = g
	}
	return out
}

// assertNoUserBind checks that only the service account ever bound.
func (h *verifyHarness) assertNoUserBind() {
	h.t.Helper()
	for _, op := range h.ldap.Ops() {
		if op.Kind == "bind" && !strings.EqualFold(op.BindDN, ldaptest.ServiceDN) {
			h.t.Fatalf("bind as someone other than the service account: %+v", op)
		}
	}
}

// assertNoLookup checks the directory never saw an id lookup.
func (h *verifyHarness) assertNoLookup() {
	h.t.Helper()
	for _, op := range h.ldap.Ops() {
		if op.Kind == "search" && (strings.Contains(op.Filter, "objectGUID=") || strings.Contains(op.Filter, "entryUUID=")) {
			h.t.Fatalf("directory contacted: %+v", op)
		}
	}
}

func TestResolveGroupsDirectWithPrimaryGroup(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{noKeys: true}) // no HPKE key needed: no password
	h.ldap.SetAttr(ldaptest.AdaDN, "userAccountControl", "512")
	h.ldap.SetAttr(ldaptest.AdaDN, "accountExpires", "9223372036854775807")
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: adaUUID})
	if r.Result != ResultOK || r.Directory.Kind != KindActiveDirectory || r.GroupsMechanism != MechanismMemberOf {
		t.Fatalf("result = %s", body)
	}
	if r.AccountEnabled == nil || !*r.AccountEnabled || r.AccountStateKnown == nil || !*r.AccountStateKnown {
		t.Fatalf("account state = %s", body)
	}
	got := groupSet(r)
	if len(got) != 3 {
		t.Fatalf("groups = %s", body)
	}
	if g := got[strings.ToLower(ldaptest.StaffDN)]; g.ObjectGUID != staffUUID || g.Name != "Staff" || g.Primary {
		t.Fatalf("Staff = %+v", g)
	}
	if g := got[strings.ToLower(ldaptest.DomUsersDN)]; !g.Primary || g.ObjectGUID != domUsersUUID {
		t.Fatalf("primary group = %+v", g)
	}
	if g := got[strings.ToLower(ldaptest.OutsideDN)]; !g.GUIDUnavailable || g.ObjectGUID != "" || g.Name != "Partner Access" {
		t.Fatalf("group outside base DN = %+v", g)
	}
	if r.GroupsTruncated || r.GroupsFallback != "" || bytes.Contains(body, []byte(`"user"`)) || bytes.Contains(body, []byte(`retry_after`)) {
		t.Fatalf("unexpected members: %s", body)
	}
	h.assertNoUserBind()
	// The lookup is under the base DN with user_filter and the escaped
	// binary objectGUID.
	var sawLookup bool
	for _, op := range h.ldap.Ops() {
		if op.Kind == "search" && strings.Contains(op.Filter, "objectGUID=") {
			sawLookup = true
			if !strings.EqualFold(op.Base, ldaptest.BaseDN) || !strings.Contains(op.Filter, "objectCategory=person") {
				t.Fatalf("lookup = %+v", op)
			}
		}
	}
	if !sawLookup {
		t.Fatal("no objectGUID lookup")
	}
	logs := h.logs.String()
	if !strings.Contains(logs, `"msg":"bridge_resolve_groups"`) || !strings.Contains(logs, `"group_count":3`) {
		t.Fatalf("event missing: %s", logs)
	}
	for _, secret := range []string{adaUUID, "Ada Lovelace", "Staff", "Partner", "objectGUID", "a1a1"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log carries %q: %s", secret, logs)
		}
	}
}

func TestResolveGroupsNested(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.SetAttr(ldaptest.AdaDN, "userAccountControl", "512")
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: adaUUID, Groups: GroupsNested})
	if r.Result != ResultOK || r.GroupsMechanism != MechanismInChain {
		t.Fatalf("result = %s", body)
	}
	got := groupSet(r)
	for _, dn := range []string{ldaptest.StaffDN, ldaptest.AllStaffDN, ldaptest.DomUsersDN, ldaptest.OutsideDN} {
		if _, ok := got[strings.ToLower(dn)]; !ok {
			t.Fatalf("missing %s: %s", dn, body)
		}
	}
	if !got[strings.ToLower(ldaptest.DomUsersDN)].Primary {
		t.Fatalf("primary flag missing: %s", body)
	}
	h.assertNoUserBind()
}

func TestResolveGroupsTruncated(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{manyGroups: 12})
	h.ldap.SetAttr(ldaptest.ManyDN, "userAccountControl", "512")
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: manyUUID})
	if r.Result != ResultOK || !r.GroupsTruncated || len(r.Groups) != 5 {
		t.Fatalf("result = %s", body)
	}
	if !strings.Contains(h.logs.String(), `"groups_truncated":true`) {
		t.Fatalf("truncated flag not logged: %s", h.logs.String())
	}
}

func TestResolveGroupsNotFound(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: unknownUUID})
	if r.Result != ResultNotFound || r.Groups != nil || r.AccountEnabled != nil || r.AccountStateKnown != nil || r.Directory.Kind != KindActiveDirectory {
		t.Fatalf("result = %s", body)
	}
}

func TestResolveGroupsOutOfScope(t *testing.T) {
	peopleBase := func(m map[string]any) {
		m["ldap"].(map[string]any)["base_dn"] = "OU=People," + ldaptest.BaseDN
	}
	t.Run("outside base DN", func(t *testing.T) {
		h := newVerifyHarness(t, vhOptions{mutate: peopleBase})
		// Ada is under the base: ok. Domain Users is in the domain but
		// outside OU=People: out_of_scope.
		if r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: adaUUID}); r.Result != ResultOK {
			t.Fatalf("ada = %s", body)
		}
		r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: domUsersUUID})
		if r.Result != ResultOutOfScope || r.Groups != nil || r.AccountEnabled != nil {
			t.Fatalf("result = %s", body)
		}
		// The scope check is at the naming-context head, by id alone; the
		// DN never reaches the response or the logs.
		var sawHead bool
		for _, op := range h.ldap.Ops() {
			if op.Kind == "search" && strings.EqualFold(op.Base, ldaptest.BaseDN) && strings.HasPrefix(op.Filter, "(objectGUID=") {
				sawHead = true
			}
		}
		if !sawHead {
			t.Fatal("no naming-context head search")
		}
		if bytes.Contains(body, []byte("Domain Users")) || strings.Contains(h.logs.String(), "Domain Users") {
			t.Fatalf("DN leaked: %s", body)
		}
	})
	t.Run("not matching user_filter", func(t *testing.T) {
		h := newVerifyHarness(t, vhOptions{})
		r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: staffUUID}) // a group
		if r.Result != ResultOutOfScope {
			t.Fatalf("result = %s", body)
		}
	})
	t.Run("other naming context is not_found", func(t *testing.T) {
		h := newVerifyHarness(t, vhOptions{})
		h.ldap.SetAttr(ldaptest.ConfigEntry, "objectGUID", string(ldaptest.GUID(0x77)))
		r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: "77777777-7777-7777-7777-777777777777"})
		if r.Result != ResultNotFound {
			t.Fatalf("result = %s", body)
		}
	})
	t.Run("naming contexts unknown is not_found", func(t *testing.T) {
		h := newVerifyHarness(t, vhOptions{mutate: peopleBase})
		h.ldap.NamingContexts = nil
		r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: domUsersUUID})
		if r.Result != ResultNotFound {
			t.Fatalf("result = %s (fail closed: never out_of_scope without evidence)", body)
		}
	})
}

func TestResolveGroupsAccountState(t *testing.T) {
	past := "130000000000000000"    // 2012-12-14
	future := "9000000000000000000" // far future
	cases := []struct {
		name           string
		uac, expires   string
		enabled, known bool
	}{
		{"enabled", "512", "0", true, true},
		{"never expires", "512", "9223372036854775807", true, true},
		{"expires later", "512", future, true, true},
		{"disabled", "514", "0", false, true},
		{"disabled with other bits", "66050", "", false, true},
		{"expired", "512", past, false, true},
		{"locked out is not disabled", "528", "0", true, true},
		{"uac unreadable", "", "", false, false},
		{"uac garbage", "x", "", false, false},
		{"expires garbage", "512", "soon", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newVerifyHarness(t, vhOptions{})
			if c.uac != "" {
				h.ldap.SetAttr(ldaptest.AdaDN, "userAccountControl", c.uac)
			}
			if c.expires != "" {
				h.ldap.SetAttr(ldaptest.AdaDN, "accountExpires", c.expires)
			}
			r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: adaUUID})
			if r.Result != ResultOK || r.AccountEnabled == nil || r.AccountStateKnown == nil ||
				*r.AccountEnabled != c.enabled || *r.AccountStateKnown != c.known {
				t.Fatalf("result = %s", body)
			}
		})
	}
}

func TestADAccountEnabledExpiryBoundary(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ft := now.Unix()*10_000_000 + fileTimeUnixEpoch
	entry := func(exp int64) *ldapconn.Entry {
		return &ldapconn.Entry{Attributes: []ldapconn.Attribute{
			{Name: "userAccountControl", Values: [][]byte{[]byte("512")}},
			{Name: "accountExpires", Values: [][]byte{[]byte(strconv.FormatInt(exp, 10))}},
		}}
	}
	if en, known := adAccountEnabled(entry(ft), now); en || !known {
		t.Fatal("expiring now must count as expired")
	}
	if en, _ := adAccountEnabled(entry(ft+10_000_000), now); !en {
		t.Fatal("expiring in a second must still be enabled")
	}
	if en, known := adAccountEnabled(entry(-1), now); en || known {
		t.Fatal("negative accountExpires must fail closed")
	}
	if !fileTime(fileTimeUnixEpoch).Equal(time.Unix(0, 0)) {
		t.Fatal("FILETIME epoch")
	}
}

func TestResolveGroupsNonADFallback(t *testing.T) {
	const id = "0a0b0c0d-1111-2222-3333-444455556666"
	h := newVerifyHarness(t, vhOptions{nonAD: true})
	h.ldap.SetAttr(ldaptest.AdaDN, "entryUUID", id)
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: id, Groups: GroupsNested})
	if r.Result != ResultOK || r.Directory.Kind != KindLDAP {
		t.Fatalf("result = %s", body)
	}
	if r.GroupsFallback != GroupsDirect || r.GroupsMechanism != MechanismDirectFallback {
		t.Fatalf("fallback = %s", body)
	}
	if r.AccountEnabled == nil || !*r.AccountEnabled || r.AccountStateKnown == nil || *r.AccountStateKnown {
		t.Fatalf("account state = %s", body)
	}
	if _, ok := groupSet(r)[strings.ToLower(ldaptest.StaffDN)]; !ok {
		t.Fatalf("groups = %s", body)
	}
	// The entry also carries an objectGUID, which verify-credentials returns
	// in preference to entryUUID: it is an id on this directory too.
	if r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: adaUUID}); r.Result != ResultOK {
		t.Fatalf("objectGUID not matched on non-AD: %s", body)
	}
	h.assertNoUserBind()
}

func TestResolveGroupsRejectsBadTokens(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	body := []byte(`{"object_guid":"` + adaUUID + `"}`)

	// No token.
	resp, err := http.Post(h.client.BaseURL+"/v1/resolve-groups", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", resp.StatusCode)
	}

	// Signed by a key the issuer does not publish.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bad := *h.client
	bad.SigningKey = other
	// Refused before the token verified: 401 and unsigned, so a client that
	// verifies responses refuses it too.
	if status, _, err := bad.ResolveGroups(context.Background(), testclient.ResolveRequest{ObjectGUID: adaUUID}); !errors.Is(err, testclient.ErrResponseSignature) || status != http.StatusUnauthorized {
		t.Fatalf("foreign key: %d %v", status, err)
	}

	// A token for another route (path binding).
	tok, err := h.client.Token(http.MethodPost, "/v1/search", body, testclient.NewJTI())
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.client.BaseURL+"/v1/resolve-groups", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token for another path: %d", resp.StatusCode)
	}

	// A token over another body (body binding).
	jti := testclient.NewJTI()
	tok, err = h.client.Token(http.MethodPost, "/v1/resolve-groups", []byte(`{"object_guid":"`+unknownUUID+`"}`), jti)
	if err != nil {
		t.Fatal(err)
	}
	req, err = http.NewRequest(http.MethodPost, h.client.BaseURL+"/v1/resolve-groups", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token over another body: %d", resp.StatusCode)
	}
	h.assertNoLookup()
}

func TestResolveGroupsRejectsBadInput(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	cases := map[string]string{
		"missing object_guid": `{}`,
		"braced uuid":         `{"object_guid":"{` + adaUUID + `}"}`,
		"no hyphens":          `{"object_guid":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"}`,
		"short uuid":          `{"object_guid":"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a"}`,
		"uuid as number":      `{"object_guid":5}`,
		"groups none":         `{"object_guid":"` + adaUUID + `","groups":"none"}`,
		"groups other":        `{"object_guid":"` + adaUUID + `","groups":"all"}`,
		"unknown member":      `{"object_guid":"` + adaUUID + `","attributes":["mail"]}`,
		"trailing data":       `{"object_guid":"` + adaUUID + `"} {}`,
		"not json":            `object_guid=` + adaUUID,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			status, resp, err := h.client.Post(context.Background(), "/v1/resolve-groups", []byte(body), testclient.NewJTI())
			if err != nil {
				t.Fatal(err)
			}
			if status != http.StatusBadRequest || !bytes.Contains(resp, []byte(`"invalid_request"`)) {
				t.Fatalf("status %d: %s", status, resp)
			}
		})
	}
	h.assertNoLookup()
}

func TestResolveGroupsSharesTheGate(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"rate_per_minute": 1} }})
	if r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: unknownUUID}); r.Result != ResultNotFound {
		t.Fatalf("first = %s", body)
	}
	status, _, body := h.resolve(testclient.ResolveRequest{ObjectGUID: unknownUUID})
	if status != http.StatusTooManyRequests || !bytes.Contains(body, []byte(`"rate_limited"`)) {
		t.Fatalf("second: %d %s", status, body)
	}
	// The token was spent on a lookup: a credential check is refused too.
	if status, _ := h.call(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}); status != http.StatusTooManyRequests {
		t.Fatalf("verify after resolve: %d", status)
	}
}

func TestResolveGroupsDirectoryUnavailable(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	_ = h.ldap.Close()
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: adaUUID})
	if r.Result != ResultDirectoryDown || r.Directory.Kind != KindUnknown || r.Groups != nil {
		t.Fatalf("result = %s", body)
	}
}

func TestResolveResponseJSONShape(t *testing.T) {
	b, err := ResolveResponseJSON(&ResolveResult{Result: ResultThrottled, DirectoryKind: KindActiveDirectory, RetryAfterSeconds: 30})
	if err != nil || string(b) != `{"result":"throttled","retry_after_seconds":30,"directory":{"kind":"active_directory"}}` {
		t.Fatalf("throttled = %s %v", b, err)
	}
	b, _ = ResolveResponseJSON(&ResolveResult{Result: ResultOK, DirectoryKind: KindLDAP, AccountEnabled: true, GroupsMechanism: MechanismMemberOf})
	if string(b) != `{"result":"ok","account_enabled":true,"account_state_known":false,"groups":[],"groups_mechanism":"member_of","directory":{"kind":"ldap"}}` {
		t.Fatalf("ok = %s", b)
	}
	b, _ = ResolveResponseJSON(&ResolveResult{Result: ResultOutOfScope, DirectoryKind: KindActiveDirectory, AccountEnabled: true, Groups: []VerifyGroup{{DN: "x"}}})
	if string(b) != `{"result":"out_of_scope","directory":{"kind":"active_directory"}}` {
		t.Fatalf("out_of_scope = %s", b)
	}
}

// TestResolveIDFilterWorkedExample pins the worked example in doc.go.
func TestResolveIDFilterWorkedExample(t *testing.T) {
	f, err := resolveIDFilter("00112233-4455-6677-8899-aabbccddeeff", KindActiveDirectory)
	if err != nil || "(&"+DefaultUserFilter+f+")" != `(&(&(objectCategory=person)(objectClass=user))(objectGUID=\33\22\11\00\55\44\77\66\88\99\aa\bb\cc\dd\ee\ff))` {
		t.Fatalf("AD filter = %s %v", f, err)
	}
	if f, err := resolveIDFilter("00112233-4455-6677-8899-aabbccddeeff", KindLDAP); err != nil || f != `(|(objectGUID=\33\22\11\00\55\44\77\66\88\99\aa\bb\cc\dd\ee\ff)(entryUUID=00112233-4455-6677-8899-aabbccddeeff))` {
		t.Fatalf("LDAP filter = %s %v", f, err)
	}
	if _, err := resolveIDFilter("x", KindLDAP); err == nil {
		t.Fatal("bad uuid accepted")
	}
}

// TestResolveGroupsAcceptsUpperCaseUUID: a canonical UUID in upper case is
// the same id; it is lower-cased before the lookup.
func TestResolveGroupsAcceptsUpperCaseUUID(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{noKeys: true})
	r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: strings.ToUpper(adaUUID)})
	if r.Result != ResultOK {
		t.Fatalf("upper case = %s", body)
	}
	if r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: "A1a1A1a1-A1A1-a1a1-A1A1-a1a1a1a1A1A1"}); r.Result != ResultOK {
		t.Fatalf("mixed case = %s", body)
	}
}

// TestVerifyObjectGUIDResolves: the user.object_guid verify-credentials
// returns is always an id resolve-groups finds, whichever of objectGUID and
// entryUUID the entry carries, in whatever order and case the directory
// returns them.
func TestVerifyObjectGUIDResolves(t *testing.T) {
	const upper = "0A0B0C0D-1111-2222-3333-44445555666F"
	cases := map[string]struct {
		nonAD bool
		set   func(*ldaptest.Server)
		want  string
	}{
		"ad objectGUID": {want: adaUUID},
		"ldap objectGUID and entryUUID": {nonAD: true, want: adaUUID, set: func(s *ldaptest.Server) {
			s.SetAttr(ldaptest.AdaDN, "entryUUID", upper)
		}},
		"ldap upper-case entryUUID only": {nonAD: true, want: strings.ToLower(upper), set: func(s *ldaptest.Server) {
			s.SetAttr(ldaptest.AdaDN, "objectGUID")
			s.SetAttr(ldaptest.AdaDN, "entryUUID", upper)
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newVerifyHarness(t, vhOptions{nonAD: c.nonAD})
			if c.set != nil {
				c.set(h.ldap)
			}
			// The fixture returns attributes in map order: repeat so that
			// both orders are seen.
			for range 20 {
				status, v := h.call(testclient.Input{Login: "ada", Password: ldaptest.AdaPass})
				if status != http.StatusOK || v.Result != ResultOK || v.User == nil {
					t.Fatalf("verify: %d %+v", status, v)
				}
				if v.User.ObjectGUID != c.want {
					t.Fatalf("object_guid = %q, want %q", v.User.ObjectGUID, c.want)
				}
				if r, body := h.resolveOK(testclient.ResolveRequest{ObjectGUID: v.User.ObjectGUID}); r.Result != ResultOK {
					t.Fatalf("resolve(verify's object_guid) = %s", body)
				}
			}
		})
	}
}

func TestEntryUUIDChoice(t *testing.T) {
	guid := ldaptest.GUID(0xa1)
	const eu = "0A0B0C0D-1111-2222-3333-44445555666F"
	attr := func(n string, v []byte) ldapconn.Attribute { return ldapconn.Attribute{Name: n, Values: [][]byte{v}} }
	cases := []struct {
		name  string
		kind  string
		attrs []ldapconn.Attribute
		want  string
	}{
		{"guid first", KindLDAP, []ldapconn.Attribute{attr("objectGUID", guid), attr("entryUUID", []byte(eu))}, adaUUID},
		{"entryUUID first", KindLDAP, []ldapconn.Attribute{attr("entryUUID", []byte(eu)), attr("objectGUID", guid)}, adaUUID},
		{"entryUUID lower-cased", KindLDAP, []ldapconn.Attribute{attr("entryUUID", []byte(eu))}, strings.ToLower(eu)},
		{"unknown kind entryUUID", KindUnknown, []ldapconn.Attribute{attr("entryUUID", []byte(eu))}, strings.ToLower(eu)},
		{"bad objectGUID falls back", KindLDAP, []ldapconn.Attribute{attr("objectGUID", []byte("short")), attr("entryUUID", []byte(eu))}, strings.ToLower(eu)},
		{"non-canonical entryUUID", KindLDAP, []ldapconn.Attribute{attr("entryUUID", []byte("{"+eu+"}"))}, ""},
		{"ad ignores entryUUID", KindActiveDirectory, []ldapconn.Attribute{attr("entryUUID", []byte(eu))}, ""},
		{"none", KindLDAP, nil, ""},
	}
	for _, c := range cases {
		if got := entryUUID(ldapconn.Entry{DN: "cn=x", Attributes: c.attrs}, c.kind); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
