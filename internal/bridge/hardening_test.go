package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

// search POSTs a /v1/search body with a valid token and returns the status
// and body.
func (h *verifyHarness) search(body map[string]any) (int, []byte) {
	h.t.Helper()
	raw, _ := json.Marshal(body)
	tok, err := h.client.Token(http.MethodPost, routeSearch, raw, testclient.NewJTI())
	if err != nil {
		h.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, h.client.BaseURL+routeSearch, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func searchesAt(h *verifyHarness, base string) int {
	n := 0
	for _, op := range h.ldap.Ops() {
		if op.Kind == "search" && strings.EqualFold(op.Base, base) {
			n++
		}
	}
	return n
}

// A search base that is lexically under the configured base DN but inside
// another naming context (configuration, schema, the DNS application
// partitions) is refused before the directory is searched there. Bases in
// the configured base's own naming context still work.
func TestSearchRefusesOtherNamingContexts(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	for _, base := range []string{
		ldaptest.ConfigNC, ldaptest.ConfigEntry, ldaptest.SchemaNC, ldaptest.DomainDNSNC,
		"CN=MicrosoftDNS," + ldaptest.DomainDNSNC, ldaptest.ForestDNSNC,
	} {
		status, body := h.search(map[string]any{"base_dn": base, "scope": "sub", "filter": "(objectClass=*)", "attributes": []string{"cn", "mail"}})
		if status != http.StatusBadRequest || !strings.Contains(string(body), "invalid_request") {
			t.Fatalf("%s: status %d body %s", base, status, body)
		}
		if n := searchesAt(h, base); n != 0 {
			t.Fatalf("%s: searched %d times", base, n)
		}
	}
	if !strings.Contains(h.logs.String(), `"reason":"base_dn_other_naming_context"`) {
		t.Fatalf("reason not logged: %s", h.logs.String())
	}
	for _, base := range []string{ldaptest.BaseDN, "OU=People," + ldaptest.BaseDN} {
		status, body := h.search(map[string]any{"base_dn": base, "scope": "sub", "filter": "(sAMAccountName=ada)", "attributes": []string{"cn"}})
		if status != http.StatusOK || !strings.Contains(string(body), "Ada Lovelace") {
			t.Fatalf("%s: status %d body %s", base, status, body)
		}
	}
	// The configured base's own subtree search does not reach other naming
	// contexts either (the directory stops at their boundary).
	status, body := h.search(map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"mail"}})
	if status != http.StatusOK || strings.Contains(string(body), "config@") || strings.Contains(string(body), "zone@") {
		t.Fatalf("default base: %d %s", status, body)
	}
}

// Active Directory returns 530, 531, 532, 533, 701 and 773 only for the
// right password (measured on Windows Server 2025, see doc.go), so on a
// directory identified as AD they prove the password; 775 (any password),
// 52e and 525 do not.
func TestPasswordVerifiedForADAccountStateCodes(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 50} }})
	want := map[string]bool{
		"locked": false, "disabled": true, "pwexpired": true, "mustchange": true,
		"acctexpired": true, "logonhours": true, "workstation": true, "nosuchuser": false,
	}
	for _, st := range ldaptest.StateUsers {
		r := h.ok(testclient.Input{Login: st.Login, Password: ldaptest.StatePass})
		if r.PasswordVerified == nil || *r.PasswordVerified != want[st.Login] {
			t.Fatalf("data %s (%s): %+v, want password_verified %v", st.Sub, r.Result, r, want[st.Login])
		}
		// A wrong password never proves anything: AD answers 52e, or 775
		// for a locked account whatever the password.
		r = h.ok(testclient.Input{Login: st.Login, Password: "wrong"})
		if r.PasswordVerified == nil || *r.PasswordVerified {
			t.Fatalf("data %s, wrong password: %+v", st.Sub, r)
		}
	}
	wantVerified(t, "locked, wrong password", h.ok(testclient.Input{Login: "locked", Password: "wrong"}), ResultAccountLocked, false)
}

// ldap.trust_account_state_codes=false turns the AD rule off.
func TestTrustAccountStateCodesOff(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) {
		m["auth"] = map[string]any{"max_failures": 50}
		m["ldap"].(map[string]any)["trust_account_state_codes"] = false
	}})
	for _, st := range ldaptest.StateUsers {
		r := h.ok(testclient.Input{Login: st.Login, Password: ldaptest.StatePass})
		if r.PasswordVerified == nil || *r.PasswordVerified {
			t.Fatalf("data %s with trust off: %+v", st.Sub, r)
		}
	}
}

// The same sub-codes from a directory that is not identified as Active
// Directory are not interpreted at all.
func TestAccountStateCodesIgnoredOffAD(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) {
		m["user_filter"] = "(objectClass=user)"
		m["auth"] = map[string]any{"max_failures": 50}
	}})
	for _, st := range ldaptest.StateUsers {
		h.ldap.AD = false
		r := h.ok(testclient.Input{Login: st.Login, Password: ldaptest.StatePass})
		if r.PasswordVerified == nil || *r.PasswordVerified || r.Directory.Kind != KindLDAP {
			t.Fatalf("non-AD %s: %+v", st.Login, r)
		}
	}
}

func bindsAs(h *verifyHarness, dn string) int {
	n := 0
	for _, op := range h.ldap.Ops() {
		if op.Kind == "bind" && strings.EqualFold(op.BindDN, dn) {
			n++
		}
	}
	return n
}

// With the domain's lockoutThreshold at 5 and the default max_failures of
// 5, the bridge forwards at most 3 wrong passwords (threshold - 2), so the
// directory never locks the account; the cool-down defaults to the
// directory's lockoutDuration (10 minutes) instead of 15.
func TestDomainLockoutThresholdCapsFailures(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "5")
	for i := range 3 {
		if r := h.ok(testclient.Input{Login: "ada", Password: "wrong"}); r.Result != ResultInvalidCredentials {
			t.Fatalf("attempt %d: %+v", i+1, r)
		}
	}
	for i := range 2 {
		r := h.ok(testclient.Input{Login: "ada", Password: "wrong"})
		if r.Result != ResultThrottled || r.RetryAfterSeconds < 590 || r.RetryAfterSeconds > 600 {
			t.Fatalf("attempt %d: %+v", i+4, r)
		}
	}
	// The right password during the cool-down is refused too (not forwarded).
	if r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}); r.Result != ResultThrottled {
		t.Fatalf("right password in cool-down: %+v", r)
	}
	if n := bindsAs(h, ldaptest.AdaDN); n != 3 {
		t.Fatalf("%d binds as the user reached the directory, want 3", n)
	}
}

// An explicit auth.cooldown is kept; a configured max_failures below the
// cap is kept.
func TestDomainLockoutKeepsExplicitSettings(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) {
		m["auth"] = map[string]any{"max_failures": 2, "cooldown": "20m"}
	}})
	h.ldap.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "10")
	h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	r := h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	if r.Result != ResultThrottled || r.RetryAfterSeconds < 1190 {
		t.Fatalf("%+v", r)
	}
	if n := bindsAs(h, ldaptest.AdaDN); n != 2 {
		t.Fatalf("%d binds", n)
	}
}

// A lockout threshold of 1 or 2 still allows one attempt (floor 1).
func TestDomainLockoutThresholdFloor(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "2")
	h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	if r := h.ok(testclient.Input{Login: "ada", Password: "wrong"}); r.Result != ResultThrottled {
		t.Fatalf("%+v", r)
	}
	if n := bindsAs(h, ldaptest.AdaDN); n != 1 {
		t.Fatalf("%d binds", n)
	}
}

// A fine-grained password policy (msDS-ResultantPSO) overrides the domain
// policy for its users: threshold 4 allows 2 wrong passwords, and its
// 5-minute lockoutDuration bounds the cool-down.
func TestFineGrainedPolicyCapsFailures(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	for range 2 {
		if r := h.ok(testclient.Input{Login: "psouser", Password: "wrong"}); r.Result != ResultInvalidCredentials {
			t.Fatalf("%+v", r)
		}
	}
	r := h.ok(testclient.Input{Login: "psouser", Password: "wrong"})
	if r.Result != ResultThrottled || r.RetryAfterSeconds > 300 || r.RetryAfterSeconds < 290 {
		t.Fatalf("%+v", r)
	}
	if n := bindsAs(h, ldaptest.PSOUserDN); n != 2 {
		t.Fatalf("%d binds", n)
	}
}

// When the service account cannot read the policy object, the domain
// policy applies.
func TestFineGrainedPolicyUnreadableFallsBackToDomain(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.Hidden = []string{ldaptest.PSODN}
	h.ldap.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "6")
	for range 4 {
		if r := h.ok(testclient.Input{Login: "psouser", Password: "wrong"}); r.Result != ResultInvalidCredentials {
			t.Fatalf("%+v", r)
		}
	}
	if r := h.ok(testclient.Input{Login: "psouser", Password: "wrong"}); r.Result != ResultThrottled {
		t.Fatalf("%+v", r)
	}
}

type wireGroup struct {
	DN              string `json:"dn"`
	ObjectGUID      string `json:"object_guid"`
	Name            string `json:"name"`
	Primary         *bool  `json:"primary"`
	GUIDUnavailable *bool  `json:"guid_unavailable"`
}

type wireGroups struct {
	Result          string      `json:"result"`
	GroupsMechanism string      `json:"groups_mechanism"`
	GroupsFallback  string      `json:"groups_fallback"`
	Groups          []wireGroup `json:"groups"`
}

func (h *verifyHarness) groups(login, password, mode string) wireGroups {
	h.t.Helper()
	status, body, err := h.client.VerifyCredentials(context.Background(), testclient.Input{
		Login: login, Password: password, Groups: mode, BridgeKey: h.ring.Current()})
	if err != nil || status != http.StatusOK {
		h.t.Fatalf("status %d %v", status, err)
	}
	var w wireGroups
	if err := json.Unmarshal(body, &w); err != nil {
		h.t.Fatal(err)
	}
	return w
}

// groups_mechanism says how the groups were found; the primary group is
// flagged; a group known only from memberOf (outside the base DN) has no
// object_guid and says so with guid_unavailable instead of an invented id.
func TestGroupsMechanismPrimaryAndGUIDUnavailable(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	for mode, mech := range map[string]string{GroupsDirect: "member_of", GroupsNested: "in_chain"} {
		w := h.groups("ada", ldaptest.AdaPass, mode)
		if w.Result != ResultOK || w.GroupsMechanism != mech {
			t.Fatalf("%s: mechanism %q, want %q", mode, w.GroupsMechanism, mech)
		}
		seen := map[string]wireGroup{}
		for _, g := range w.Groups {
			seen[g.DN] = g
			switch {
			case g.ObjectGUID == "" && (g.GUIDUnavailable == nil || !*g.GUIDUnavailable):
				t.Fatalf("%s: %s has no GUID and no guid_unavailable", mode, g.DN)
			case g.ObjectGUID != "" && g.GUIDUnavailable != nil:
				t.Fatalf("%s: %s has a GUID and guid_unavailable", mode, g.DN)
			case g.DN == ldaptest.DomUsersDN && (g.Primary == nil || !*g.Primary):
				t.Fatalf("%s: primary group not flagged: %+v", mode, g)
			case g.DN != ldaptest.DomUsersDN && g.Primary != nil:
				t.Fatalf("%s: %s flagged primary", mode, g.DN)
			}
		}
		if g, ok := seen[ldaptest.OutsideDN]; !ok || g.GUIDUnavailable == nil {
			t.Fatalf("%s: outside group %+v", mode, g)
		}
		if _, ok := seen[ldaptest.DomUsersDN]; !ok {
			t.Fatalf("%s: no primary group", mode)
		}
	}
	if w := h.groups("ada", ldaptest.AdaPass, GroupsNone); w.GroupsMechanism != "" || w.Groups != nil {
		t.Fatalf("none: %+v", w)
	}
}

func TestGroupsMechanismFallbackOffAD(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) { m["user_filter"] = "(objectClass=user)" }})
	w := h.groups("ada", ldaptest.AdaPass, GroupsNested)
	if w.GroupsMechanism != "direct_fallback" || w.GroupsFallback != GroupsDirect {
		t.Fatalf("%+v", w)
	}
	if w := h.groups("ada", ldaptest.AdaPass, GroupsDirect); w.GroupsMechanism != "member_of" {
		t.Fatalf("%+v", w)
	}
}

// When the naming contexts cannot be read, a search below the configured
// base fails closed (502) without searching; the configured base itself
// needs no read. The rootDSE facts are cached.
func TestNamingContextUnreadableFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.dir.rootErr = ldapconn.ErrUnavailable
	w := h.search(map[string]any{"base_dn": "OU=People,DC=corp,DC=example", "scope": "sub", "filter": "(mail=*)"})
	if w.Code != http.StatusBadGateway || len(h.dir.calls) != 0 {
		t.Fatalf("status %d, %d searches", w.Code, len(h.dir.calls))
	}
	if w := h.search(map[string]any{"scope": "sub", "filter": "(mail=*)"}); w.Code != http.StatusOK {
		t.Fatalf("configured base: %d", w.Code)
	}
	h.dir.rootErr = nil
	h.dir.ncs = []string{"DC=corp,DC=example", "CN=Configuration,DC=corp,DC=example"}
	for range 3 {
		if w := h.search(map[string]any{"base_dn": "OU=People,DC=corp,DC=example", "scope": "sub", "filter": "(mail=*)"}); w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
	}
	if w := h.search(map[string]any{"base_dn": "CN=Sites,CN=Configuration,DC=corp,DC=example", "scope": "sub", "filter": "(mail=*)"}); w.Code != http.StatusBadRequest {
		t.Fatalf("config NC: %d", w.Code)
	}
	if h.dir.rootReads != 2 { // one failed read, then one cached read
		t.Fatalf("rootDSE read %d times", h.dir.rootReads)
	}
}

func TestNearestNamingContext(t *testing.T) {
	ncs := []*ldap.DN{}
	for _, s := range []string{"DC=corp,DC=example", "CN=Configuration,DC=corp,DC=example", "CN=Schema,CN=Configuration,DC=corp,DC=example"} {
		d, _ := ldap.ParseDN(s)
		ncs = append(ncs, d)
	}
	for dn, want := range map[string]string{
		"CN=x,CN=Schema,CN=Configuration,DC=corp,DC=example": "CN=Schema,CN=Configuration,DC=corp,DC=example",
		"cn=sites,cn=configuration,dc=CORP,dc=example":       "CN=Configuration,DC=corp,DC=example",
		"OU=People,DC=corp,DC=example":                       "DC=corp,DC=example",
		"DC=other,DC=example":                                "",
	} {
		d, _ := ldap.ParseDN(dn)
		got := nearestNC(ncs, d)
		if (got == nil) != (want == "") || (got != nil && !strings.EqualFold(got.String(), want)) {
			t.Fatalf("%s: %v, want %q", dn, got, want)
		}
	}
}

func TestEffectiveBudget(t *testing.T) {
	cfg := &Config{Auth: AuthConfig{MaxFailures: 5, Cooldown: Duration(15 * time.Minute)}}
	for _, c := range []struct {
		p    *LockoutPolicy
		max  int
		cool time.Duration
	}{
		{nil, 5, 15 * time.Minute},
		{&LockoutPolicy{Threshold: 0, Duration: 10 * time.Minute}, 5, 10 * time.Minute},
		{&LockoutPolicy{Threshold: 5, Duration: 10 * time.Minute}, 3, 10 * time.Minute},
		{&LockoutPolicy{Threshold: 10, Duration: 30 * time.Minute}, 5, 15 * time.Minute},
		{&LockoutPolicy{Threshold: 3}, 1, 15 * time.Minute},
		{&LockoutPolicy{Threshold: 1, Duration: 30 * time.Second}, 1, time.Minute},
	} {
		if b := cfg.EffectiveBudget(c.p); b.MaxFailures != c.max || b.Cooldown != c.cool {
			t.Fatalf("%+v: %+v, want %d %v", c.p, b, c.max, c.cool)
		}
	}
	set := &Config{Auth: AuthConfig{MaxFailures: 5, Cooldown: Duration(20 * time.Minute), cooldownSet: true}}
	if b := set.EffectiveBudget(&LockoutPolicy{Threshold: 5, Duration: 10 * time.Minute}); b.Cooldown != 20*time.Minute || b.MaxFailures != 3 {
		t.Fatalf("explicit cooldown: %+v", b)
	}
}

func TestADInterval(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"-6000000000": 10 * time.Minute, "-9223372036854775808": 0, "0": 0, "-3000000000": 5 * time.Minute,
	} {
		if d, ok := adInterval(v); !ok || d != want {
			t.Fatalf("%s: %v %v", v, d, ok)
		}
	}
	for _, bad := range []string{"10", "x", ""} {
		if _, ok := adInterval(bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// The policy is read once (and reported) and reused, not read on every
// check; status gets the effective budget and where it came from.
func TestLockoutPolicyReportedAndCached(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "5")
	h.srv.Prime(context.Background())
	for range 3 {
		h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"})
	}
	got := h.rep.lockouts()
	if len(got) != 1 {
		t.Fatalf("policy reported %d times: %+v", len(got), got)
	}
	want := lockoutReport{policy: PolicyDomain, threshold: 5, duration: 600, configured: 5, effective: 3, cooldownSec: 600}
	if got[0] != want {
		t.Fatalf("report %+v, want %+v", got[0], want)
	}
	if n := baseReadsAt(h, ldaptest.BaseDN); n != 1 {
		t.Fatalf("domain head read %d times", n)
	}
	h.rep.mu.Lock()
	info := append([][2]any(nil), h.rep.dirInfo...)
	h.rep.mu.Unlock()
	if len(info) != 1 || info[0][0] != KindActiveDirectory || info[0][1].(int) < 1 {
		t.Fatalf("directory info reported %v, want once, active_directory with naming contexts", info)
	}
	if d := h.rep.lastDuration(); d < 0 {
		t.Fatalf("check duration %v", d)
	}
	if !strings.Contains(h.logs.String(), `"event":"bridge_lockout_policy"`) && !strings.Contains(h.logs.String(), `"msg":"bridge_lockout_policy"`) {
		t.Fatalf("no policy log: %s", h.logs.String())
	}
}

func TestLockoutPolicyNotADAndUnreadable(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) { m["user_filter"] = "(objectClass=user)" }})
	h.srv.Prime(context.Background())
	if got := h.rep.lockouts(); len(got) != 1 || got[0].policy != PolicyNotAD || got[0].effective != 5 || got[0].threshold != -1 {
		t.Fatalf("non-AD: %+v", got)
	}
	h2 := newVerifyHarness(t, vhOptions{})
	h2.ldap.Hidden = []string{ldaptest.BaseDN}
	h2.srv.Prime(context.Background())
	if got := h2.rep.lockouts(); len(got) != 1 || got[0].policy != PolicyUnreadable || got[0].effective != 5 {
		t.Fatalf("unreadable: %+v", got)
	}
}

// baseReadsAt counts base reads ("(objectClass=*)") of dn.
func baseReadsAt(h *verifyHarness, dn string) int {
	n := 0
	for _, op := range h.ldap.Ops() {
		if op.Kind == "search" && strings.EqualFold(op.Base, dn) && op.Filter == "(objectClass=*)" {
			n++
		}
	}
	return n
}

// The wire form of the additive fields: groups_mechanism beside the
// groups, primary and guid_unavailable on a group only when true.
func TestVerifyResponseJSONAdditiveFields(t *testing.T) {
	res := &VerifyResult{Result: ResultOK, PasswordVerified: true, DirectoryKind: KindActiveDirectory,
		User:            &VerifyUser{DN: "CN=u", ObjectGUID: "g", Attributes: map[string]attributeValue{}},
		GroupsRequested: true, GroupsMechanism: MechanismInChain,
		Groups: []VerifyGroup{
			{DN: "CN=Domain Users", ObjectGUID: "g1", Name: "Domain Users", Primary: true},
			{DN: "CN=Partner,DC=partner", Name: "Partner", GUIDUnavailable: true},
			{DN: "CN=Staff", ObjectGUID: "g2", Name: "Staff"},
		}}
	b, err := VerifyResponseJSON(res)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"result":"ok","password_verified":true,"user":{"dn":"CN=u","object_guid":"g","attributes":{}},` +
		`"groups":[{"dn":"CN=Domain Users","object_guid":"g1","name":"Domain Users","primary":true},` +
		`{"dn":"CN=Partner,DC=partner","name":"Partner","guid_unavailable":true},` +
		`{"dn":"CN=Staff","object_guid":"g2","name":"Staff"}],"groups_mechanism":"in_chain","directory":{"kind":"active_directory"}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	// Not ok: no groups and no mechanism.
	b, _ = VerifyResponseJSON(&VerifyResult{Result: ResultAccountDisabled, PasswordVerified: true, DirectoryKind: KindActiveDirectory, GroupsMechanism: MechanismMemberOf})
	if string(b) != `{"result":"account_disabled","password_verified":true,"directory":{"kind":"active_directory"}}` {
		t.Fatalf("%s", b)
	}
}

// A NUL or other control character in the login is refused with 400
// invalid_request (reason bad_login) before the directory is contacted; it
// is not escaped and searched for.
func TestVerifyRefusesControlCharactersInLogin(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	for _, login := range []string{"ada\x00", "ad\x00a@corp.example", "ada\x1f", "ad\u0085a", "ada\x7f"} {
		h.ldap.ResetOps()
		status, r := h.call(testclient.Input{Login: login, Password: ldaptest.AdaPass})
		if status != http.StatusBadRequest || r.Error != "invalid_request" {
			t.Fatalf("%q: %d %+v", login, status, r)
		}
		if n := len(h.ldap.Ops()); n != 0 {
			t.Fatalf("%q reached the directory (%d operations)", login, n)
		}
	}
	if !strings.Contains(h.logs.String(), `"reason":"bad_login"`) {
		t.Fatal("bad_login not logged")
	}
}

// A lockout threshold the administrator sets while the agent runs is
// applied within policyTTL (5 minutes), without a restart.
func TestLockoutPolicyChangeIsPickedUpWithoutRestart(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"}) // reads threshold 0
	h.ldap.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "5")
	// Within policyTTL the cached policy is used ...
	h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"})
	if got := h.rep.lockouts(); len(got) != 1 {
		t.Fatalf("re-read before policyTTL: %+v", got)
	}
	// ... after it (the cache is aged instead of moving the clock, which
	// would also expire the request tokens) the next check reads it again.
	h.srv.infoMu.Lock()
	h.srv.policy.at = h.srv.policy.at.Add(-policyTTL - time.Second)
	h.srv.infoMu.Unlock()
	for range 4 {
		h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	}
	if n := bindsAs(h, ldaptest.AdaDN); n != 5 { // 2 right + 3 wrong
		t.Fatalf("%d binds as the user, want 5 (the new threshold caps wrong passwords at 3)", n)
	}
	got := h.rep.lockouts()
	if len(got) != 2 || got[1].threshold != 5 || got[1].effective != 3 {
		t.Fatalf("reports %+v", got)
	}
}
