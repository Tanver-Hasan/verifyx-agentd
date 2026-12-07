package bridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/accountref"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

type verifyHarness struct {
	t      *testing.T
	srv    *Server
	ldap   *ldaptest.Server
	ring   *credkey.Ring
	resp   *respkey.Ring
	refs   *accountref.Key
	client *testclient.Client
	logs   *bytes.Buffer
	rep    *fakeReporter
	cfg    *Config
}

type vhOptions struct {
	nonAD      bool
	manyGroups int
	mutate     func(m map[string]any)
	noKeys     bool
	farGroups  int
	// sendAll makes the fake directory send every attribute regardless
	// of the request.
	sendAll bool
	// refsPath is the account reference key file ("" : a new one in the
	// harness's directory); noRefs runs without an account reference key.
	refsPath string
	noRefs   bool
	// signer replaces the response-signing key in the server (the client
	// still verifies against the harness key).
	signer ResponseSigner
}

func newVerifyHarness(t *testing.T, o vhOptions) *verifyHarness {
	t.Helper()
	ls, err := ldaptest.New()
	if err != nil {
		t.Fatal(err)
	}
	ls.ADFixture(o.manyGroups)
	if o.farGroups > 0 {
		ls.AddFarUser(o.farGroups)
	}
	ls.AD = !o.nonAD
	ls.SendAllAttributes = o.sendAll
	if err := ls.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	signKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &signKey.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	}))
	t.Cleanup(jwks.Close)

	dir := t.TempDir()
	m := map[string]any{
		"issuer":       jwks.URL,
		"connector_id": "conn_abc",
		"timeouts":     map[string]string{"dial": "2s", "tls_handshake": "2s", "operation": "3s"},
		"ldap": map[string]any{
			"url":                "ldaps://" + ls.Addr(),
			"ca_file":            writeFile(t, dir, "ca.pem", string(ls.CAPEM)),
			"bind_dn":            ldaptest.ServiceDN,
			"bind_password_file": writeFile(t, dir, "svc.pw", ldaptest.ServicePass),
			"base_dn":            ldaptest.BaseDN,
		},
		"nested_group_limit": 5,
	}
	if o.mutate != nil {
		o.mutate(m)
	}
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	var ring *credkey.Ring
	var keys PasswordKeys
	if !o.noKeys {
		ring, err = credkey.LoadOrCreate(filepath.Join(dir, credkey.FileName), credkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		keys = ring
	}
	var refs *accountref.Key
	var accountRefs AccountRefs
	if !o.noRefs {
		p := o.refsPath
		if p == "" {
			p = filepath.Join(dir, accountref.FileName)
		}
		if refs, err = accountref.LoadOrCreate(p); err != nil {
			t.Fatal(err)
		}
		accountRefs = refs
	}
	// Every response is signed and the client verifies every response, so
	// each test here also checks the response signature.
	resp, err := respkey.LoadOrCreate(filepath.Join(dir, respkey.FileName), respkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	rep := &fakeReporter{}
	var signer ResponseSigner = resp
	if o.signer != nil {
		signer = o.signer
	}
	srv, err := New(cfg, Deps{
		Logger: slog.New(slog.NewJSONHandler(&lockedWriter{w: logs}, nil)), Version: "1.2.3",
		JWKSClient: jwks.Client(), Reporter: rep, Keys: keys, AccountRefs: accountRefs, ResponseKeys: signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return &verifyHarness{t: t, srv: srv, ldap: ls, ring: ring, resp: resp, refs: refs, logs: logs, rep: rep, cfg: cfg,
		client: &testclient.Client{BaseURL: hs.URL, Issuer: jwks.URL, ConnectorID: "conn_abc", SigningKey: signKey, KeyID: "k1", ResponseKeys: resp.Keys()}}
}

type verifyResp struct {
	Result           string `json:"result"`
	PasswordVerified *bool  `json:"password_verified"`
	User             *struct {
		DN         string                    `json:"dn"`
		ObjectGUID string                    `json:"object_guid"`
		Attributes map[string]attributeValue `json:"attributes"`
	} `json:"user"`
	Groups            *[]VerifyGroup        `json:"groups"`
	GroupsTruncated   bool                  `json:"groups_truncated"`
	GroupsFallback    string                `json:"groups_fallback"`
	RetryAfterSeconds int                   `json:"retry_after_seconds"`
	AccountRef        *string               `json:"account_ref"`
	Directory         struct{ Kind string } `json:"directory"`
	Error             string                `json:"error"`
}

func (h *verifyHarness) call(in testclient.Input) (int, verifyResp) {
	h.t.Helper()
	if in.BridgeKey.KID == "" {
		in.BridgeKey = h.ring.Current()
	}
	status, body, err := h.client.VerifyCredentials(context.Background(), in)
	if err != nil {
		h.t.Fatal(err)
	}
	var r verifyResp
	if err := json.Unmarshal(body, &r); err != nil {
		h.t.Fatalf("decode %q: %v", body, err)
	}
	return status, r
}

func (h *verifyHarness) ok(in testclient.Input) verifyResp {
	h.t.Helper()
	status, r := h.call(in)
	if status != http.StatusOK {
		h.t.Fatalf("status %d: %+v", status, r)
	}
	return r
}

func TestVerifyOKReturnsAttributesAndDirectGroups(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	r := h.ok(testclient.Input{Login: "ada@corp.example", Password: ldaptest.AdaPass, Attributes: []string{"mail", "givenName"}})
	if r.Result != ResultOK || r.User == nil || r.Directory.Kind != KindActiveDirectory {
		t.Fatalf("result = %+v", r)
	}
	if !strings.EqualFold(r.User.DN, ldaptest.AdaDN) || r.User.ObjectGUID != "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1" {
		t.Fatalf("user = %+v", r.User)
	}
	if len(r.User.Attributes) != 2 || r.User.Attributes["mail"].Values[0] != "ada@corp.example" || r.User.Attributes["givenName"].Values[0] != "Ada" {
		t.Fatalf("attributes = %+v", r.User.Attributes)
	}
	if r.Groups == nil {
		t.Fatal("groups missing (default is direct)")
	}
	names := map[string]string{}
	for _, g := range *r.Groups {
		names[strings.ToLower(g.DN)] = g.Name + "|" + g.ObjectGUID
	}
	want := map[string]string{
		strings.ToLower(ldaptest.StaffDN):    "Staff|b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1",
		strings.ToLower(ldaptest.DomUsersDN): "Domain Users|b3b3b3b3-b3b3-b3b3-b3b3-b3b3b3b3b3b3",
		strings.ToLower(ldaptest.OutsideDN):  "Partner Access|",
	}
	if len(names) != len(want) {
		t.Fatalf("groups = %+v", *r.Groups)
	}
	for k, v := range want {
		if names[k] != v {
			t.Fatalf("group %s = %q, want %q (all: %+v)", k, names[k], v, *r.Groups)
		}
	}
	// The user bind is on its own connection; every search, including the
	// reads after the bind, is on the service account's connection.
	var userConn int
	for _, op := range h.ldap.Ops() {
		if op.Kind == "bind" && strings.EqualFold(op.BindDN, ldaptest.AdaDN) {
			userConn = op.Conn
		}
	}
	if userConn == 0 {
		t.Fatal("no user bind")
	}
	for _, op := range h.ldap.Ops() {
		if op.Kind == "search" && (op.Conn == userConn || (op.Base != "" && !strings.EqualFold(op.BindDN, ldaptest.ServiceDN))) {
			t.Fatalf("search not on the service connection: %+v", op)
		}
	}
	if len(h.rep.results) != 1 || h.rep.results[0] != ResultOK {
		t.Fatalf("reported = %v", h.rep.results)
	}
}

func TestVerifyEveryLoginAttributeAndAttributeAllowList(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	for _, login := range []string{"ada", "ada@corp.example", "  ADA@corp.example  "} {
		if r := h.ok(testclient.Input{Login: login, Password: ldaptest.AdaPass, Groups: "none"}); r.Result != ResultOK || r.Groups != nil {
			t.Fatalf("%q: %+v", login, r)
		}
	}
	// Restricting login attributes: "ada" is a sAMAccountName, not a mail.
	if r := h.ok(testclient.Input{Login: "ada", LoginAttributes: []string{"mail"}, Password: ldaptest.AdaPass}); r.Result != ResultNotFound {
		t.Fatalf("restricted login attributes: %+v", r)
	}
	for _, in := range []testclient.Input{
		{Login: "ada", Password: ldaptest.AdaPass, Attributes: []string{"unicodePwd"}},
		{Login: "ada", Password: ldaptest.AdaPass, LoginAttributes: []string{"cn"}},
		{Login: "ada", Password: ldaptest.AdaPass, Groups: "all"},
		{Login: "ad\x01a", Password: ldaptest.AdaPass},
		{Login: strings.Repeat("a", 257), Password: ldaptest.AdaPass},
		{Login: "   ", Password: ldaptest.AdaPass},
	} {
		h.ldap.ResetOps()
		if status, r := h.call(in); status != http.StatusBadRequest || r.Error != "invalid_request" {
			t.Fatalf("%+v: status %d %+v", in, status, r)
		}
		if len(h.ldap.Ops()) != 0 {
			t.Fatalf("%+v reached the directory", in)
		}
	}
}

func TestVerifyFailureCodes(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 50} }})
	want := map[string]string{
		"locked": ResultAccountLocked, "disabled": ResultAccountDisabled, "pwexpired": ResultPasswordExpired,
		"mustchange": ResultMustChangePassword, "acctexpired": ResultAccountExpired, "logonhours": ResultLogonNotPermitted,
		"workstation": ResultLogonNotPermitted, "nosuchuser": ResultNotFound,
		"protected": ResultLogonNotPermitted, "toomanysids": ResultLogonNotPermitted, "nologonright": ResultLogonNotPermitted,
	}
	for _, st := range ldaptest.StateUsers {
		r := h.ok(testclient.Input{Login: st.Login, Password: ldaptest.StatePass})
		if r.Result != want[st.Login] || r.User != nil || r.Groups != nil {
			t.Fatalf("%s (data %s): %+v, want %s", st.Login, st.Sub, r, want[st.Login])
		}
	}
	if r := h.ok(testclient.Input{Login: "ada", Password: "wrong"}); r.Result != ResultInvalidCredentials {
		t.Fatalf("wrong password: %+v", r)
	}
}

func TestVerifyNotFoundEqualisesAndAmbiguousNeverBinds(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	if r := h.ok(testclient.Input{Login: "nobody@corp.example", Password: "whatever"}); r.Result != ResultNotFound {
		t.Fatalf("%+v", r)
	}
	equalised := false
	for _, op := range h.ldap.Ops() {
		if op.Kind == "bind" && strings.HasPrefix(op.BindDN, equaliserRDN+",") {
			equalised = !op.EmptyPassword
		}
	}
	if !equalised {
		t.Fatalf("not_found did not perform the equalising bind: %+v", h.ldap.Ops())
	}
	h.ldap.ResetOps()
	if r := h.ok(testclient.Input{Login: "dup@corp.example", Password: ldaptest.StatePass}); r.Result != ResultAmbiguous {
		t.Fatalf("%+v", r)
	}
	for _, op := range h.ldap.Ops() {
		if op.Kind == "bind" && !strings.EqualFold(op.BindDN, ldaptest.ServiceDN) {
			t.Fatalf("ambiguous login bound %+v", op)
		}
	}
}

func TestVerifyEmptyPasswordNeverReachesTheDirectory(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	// Over HTTP an empty plaintext does not open.
	if status, r := h.call(testclient.Input{Login: "ada", Password: ""}); status != http.StatusBadRequest || r.Error != "invalid_request" {
		t.Fatalf("status %d %+v", status, r)
	}
	// Called directly (the CLI path) it is refused before any LDAP traffic.
	if _, err := h.srv.VerifyCredentials(context.Background(), VerifyRequest{Login: "ada", Password: nil}); QueryFailure(err) != "empty_password" {
		t.Fatalf("err = %v", err)
	}
	for _, op := range h.ldap.Ops() {
		if op.EmptyPassword {
			t.Fatalf("empty-password bind reached the server: %+v", op)
		}
	}
	if len(h.ldap.Ops()) != 0 {
		t.Fatalf("directory contacted: %+v", h.ldap.Ops())
	}
}

func TestVerifyNestedGroupsAndTruncation(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{manyGroups: 7})
	r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "nested"})
	found := map[string]bool{}
	for _, g := range *r.Groups {
		found[strings.ToLower(g.DN)] = true
	}
	for _, dn := range []string{ldaptest.StaffDN, ldaptest.AllStaffDN, ldaptest.DomUsersDN} {
		if !found[strings.ToLower(dn)] {
			t.Fatalf("nested groups missing %s: %+v", dn, *r.Groups)
		}
	}
	if r.GroupsTruncated {
		t.Fatal("truncated without reaching the limit")
	}
	r = h.ok(testclient.Input{Login: "many", Password: ldaptest.ManyPass, Groups: "nested"})
	if len(*r.Groups) != 5 || !r.GroupsTruncated {
		t.Fatalf("limit 5: %d groups, truncated %v", len(*r.Groups), r.GroupsTruncated)
	}
	r = h.ok(testclient.Input{Login: "many", Password: ldaptest.ManyPass, Groups: "direct"})
	if len(*r.Groups) != 5 || !r.GroupsTruncated {
		t.Fatalf("direct limit 5: %d groups, truncated %v", len(*r.Groups), r.GroupsTruncated)
	}
}

func TestVerifyNonADDirectory(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) { m["user_filter"] = "(objectClass=user)" }})
	r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "nested"})
	if r.Result != ResultOK || r.Directory.Kind != KindLDAP || r.GroupsFallback != GroupsDirect {
		t.Fatalf("%+v", r)
	}
	for _, g := range *r.Groups {
		if strings.EqualFold(g.DN, ldaptest.AllStaffDN) || strings.EqualFold(g.DN, ldaptest.DomUsersDN) {
			t.Fatalf("non-AD returned nested or primary group %s", g.DN)
		}
	}
	// Without AD diagnostics an account-state refusal is a plain 49.
	if r := h.ok(testclient.Input{Login: "locked", Password: ldaptest.StatePass}); r.Result != ResultInvalidCredentials {
		t.Fatalf("%+v", r)
	}
}

func TestVerifyThrottleStopsBeforeTheDirectory(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) {
		m["auth"] = map[string]any{"max_failures": 3, "failure_window": "10m", "cooldown": "5m"}
	}})
	for i := range 3 {
		if r := h.ok(testclient.Input{Login: "ada", Password: "wrong"}); r.Result != ResultInvalidCredentials {
			t.Fatalf("attempt %d: %+v", i, r)
		}
	}
	h.ldap.ResetOps()
	r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass})
	if r.Result != ResultThrottled || r.RetryAfterSeconds < 290 || r.RetryAfterSeconds > 300 {
		t.Fatalf("%+v", r)
	}
	for _, op := range h.ldap.Ops() {
		if op.Kind == "bind" && strings.EqualFold(op.BindDN, ldaptest.AdaDN) {
			t.Fatal("throttled attempt contacted the directory with the user's credentials")
		}
	}
}

func TestVerifySuccessResetsFailures(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 3} }})
	for range 2 {
		h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	}
	if r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"}); r.Result != ResultOK {
		t.Fatalf("%+v", r)
	}
	for range 2 {
		if r := h.ok(testclient.Input{Login: "ada", Password: "wrong"}); r.Result != ResultInvalidCredentials {
			t.Fatalf("counter not reset: %+v", r)
		}
	}
}

func TestVerifyHPKEFailures(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	other, err := credkey.LoadOrCreate(filepath.Join(t.TempDir(), credkey.FileName), credkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.call(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, BridgeKey: other.Current()}); status != http.StatusBadRequest {
		t.Fatalf("unknown kid: %d", status)
	}
	if !strings.Contains(h.logs.String(), `"reason":"unknown_kid"`) {
		t.Fatal("unknown_kid not logged")
	}
	// A key with the right kid but encrypted to another key does not open.
	k := other.Current()
	k.KID = h.ring.Current().KID
	if status, _ := h.call(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, BridgeKey: k}); status != http.StatusBadRequest {
		t.Fatalf("wrong key: %d", status)
	}
	if !strings.Contains(h.logs.String(), `"reason":"decrypt_failed"`) {
		t.Fatal("decrypt_failed not logged")
	}

	// A body encrypted for one jti, replayed under another token, fails.
	jti := testclient.NewJTI()
	in := testclient.Input{Login: "ada", Password: ldaptest.AdaPass, BridgeKey: h.ring.Current()}
	body, _ := h.client.Body(in, jti)
	tok, _ := h.client.Token(http.MethodPost, routeVerify, body, testclient.NewJTI())
	if status := h.post(body, tok); status != http.StatusBadRequest {
		t.Fatalf("replayed ciphertext under a new jti: %d", status)
	}
	// The login is bound too: swap it in the body.
	body2 := bytes.Replace(body, []byte(`"login":"ada"`), []byte(`"login":"bob"`), 1)
	tok2, _ := h.client.Token(http.MethodPost, routeVerify, body2, jti)
	if status := h.post(body2, tok2); status != http.StatusBadRequest {
		t.Fatalf("ciphertext with another login: %d", status)
	}
	// Suite ids other than the fixed ones.
	for _, swap := range [][2]string{{`"kem":32`, `"kem":16`}, {`"kdf":1`, `"kdf":2`}, {`"aead":3`, `"aead":1`}} {
		b := bytes.Replace(body, []byte(swap[0]), []byte(swap[1]), 1)
		tk, _ := h.client.Token(http.MethodPost, routeVerify, b, testclient.NewJTI())
		if status := h.post(b, tk); status != http.StatusBadRequest {
			t.Fatalf("suite %s accepted: %d", swap[1], status)
		}
	}
	if !strings.Contains(h.logs.String(), `"reason":"unsupported_suite"`) {
		t.Fatal("unsupported_suite not logged")
	}
}

func (h *verifyHarness) post(body []byte, tok string) int {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.client.BaseURL+routeVerify, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestVerifyPreviousKeyDuringGrace(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	old := h.ring.Current()
	path := filepath.Join(filepath.Dir(h.cfg.LDAP.CAFile), credkey.FileName)
	rotated, err := credkey.Rotate(path, credkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The running bridge reloads the file and opens both keys.
	if r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, BridgeKey: rotated.Current(), Groups: "none"}); r.Result != ResultOK {
		t.Fatalf("new key: %+v", r)
	}
	if r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, BridgeKey: old, Groups: "none"}); r.Result != ResultOK {
		t.Fatalf("previous key in grace: %+v", r)
	}
}

func TestVerifyRateAndConcurrencyLimits(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"rate_per_minute": 1} }})
	h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"})
	if status, r := h.call(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}); status != http.StatusTooManyRequests || r.Error != "rate_limited" {
		t.Fatalf("status %d %+v", status, r)
	}
	g := newRateGate(1, 100, time.Now)
	release, why := g.acquire()
	if why != "" {
		t.Fatal(why)
	}
	if _, why := g.acquire(); why != "busy" {
		t.Fatalf("second concurrent: %q", why)
	}
	release()
	if _, why := g.acquire(); why != "" {
		t.Fatalf("after release: %q", why)
	}
}

func TestVerifyDirectoryUnavailableAndNotConfigured(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	_ = h.ldap.Close()
	if r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}); r.Result != ResultDirectoryDown || r.User != nil {
		t.Fatalf("%+v", r)
	}
	nk := newVerifyHarness(t, vhOptions{noKeys: true})
	jti := testclient.NewJTI()
	body, _ := nk.client.Body(testclient.Input{Login: "ada", Password: "x", BridgeKey: h.ring.Current()}, jti)
	tok, _ := nk.client.Token(http.MethodPost, routeVerify, body, jti)
	if status := nk.post(body, tok); status != http.StatusServiceUnavailable {
		t.Fatalf("no keys: %d", status)
	}
}

func TestVerifyLogsNoSecrets(t *testing.T) {
	const (
		fakeLogin = "FAKE-LOGIN-91ab@corp.example"
		fakePass  = "FAKE-PASSWORD-77cd"
	)
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.Add(&ldaptest.Entry{DN: "CN=FAKE-DN-SECRET-55ef,OU=People," + ldaptest.BaseDN, Password: fakePass, Attrs: map[string][][]byte{
		"objectClass": {[]byte("user")}, "objectCategory": {[]byte("person")}, "mail": {[]byte(fakeLogin)},
	}})
	h.ok(testclient.Input{Login: fakeLogin, Password: fakePass})
	h.ok(testclient.Input{Login: fakeLogin, Password: "FAKE-WRONG-PASSWORD-11"})
	h.ok(testclient.Input{Login: "FAKE-MISSING-LOGIN-22", Password: fakePass})
	logs := h.logs.String()
	for _, s := range []string{fakeLogin, fakePass, "FAKE-DN-SECRET", "FAKE-WRONG-PASSWORD", "FAKE-MISSING-LOGIN", "FAKE-LOGIN"} {
		if strings.Contains(logs, s) {
			t.Fatalf("%q in logs:\n%s", s, logs)
		}
	}
	if !strings.Contains(logs, `"msg":"bridge_verify_credentials"`) {
		t.Fatal("no per-attempt event")
	}
	if !strings.Contains(logs, `"user_found":true`) || !strings.Contains(logs, `"result":"not_found"`) {
		t.Fatalf("per-attempt fields missing:\n%s", logs)
	}
}

func TestMapBindResult(t *testing.T) {
	ad := func(sub string) error { return &ldapconn.BindError{Code: 49, Diagnostic: ldaptest.ADBindDiag(sub)} }
	pp := func(code uint16, p string) error { return &ldapconn.BindError{Code: code, PasswordPolicy: p} }
	cases := []struct {
		err      error
		kind     string
		want     string
		verified bool
		cause    string
	}{
		{nil, KindActiveDirectory, ResultOK, true, ""},
		{nil, KindLDAP, ResultOK, true, ""},
		// Active Directory: 530, 531, 532, 533, 701 and 773 are returned only
		// for the right password (measured, doc.go); 525, 52e and 775 never
		// prove it.
		{ad("525"), KindActiveDirectory, ResultNotFound, false, ""},
		{ad("52e"), KindActiveDirectory, ResultInvalidCredentials, false, ""},
		{ad("530"), KindActiveDirectory, ResultLogonNotPermitted, true, ""},
		{ad("531"), KindActiveDirectory, ResultLogonNotPermitted, true, ""},
		{ad("532"), KindActiveDirectory, ResultPasswordExpired, true, ""},
		{ad("533"), KindActiveDirectory, ResultAccountDisabled, true, ""},
		{ad("701"), KindActiveDirectory, ResultAccountExpired, true, ""},
		{ad("773"), KindActiveDirectory, ResultMustChangePassword, true, ""},
		{ad("775"), KindActiveDirectory, ResultAccountLocked, false, ""},
		// 52f (Protected Users, reported), 568 and 569: not measured, never
		// proof of the password, but not a wrong password either.
		{ad("52f"), KindActiveDirectory, ResultLogonNotPermitted, false, CauseAccountRestriction},
		{ad("52F"), KindActiveDirectory, ResultLogonNotPermitted, false, CauseAccountRestriction},
		{ad("568"), KindActiveDirectory, ResultLogonNotPermitted, false, CauseTooManySIDs},
		{ad("569"), KindActiveDirectory, ResultLogonNotPermitted, false, CauseLogonTypeNotGranted},
		// Off Active Directory the sub-code means nothing: result 49 is a
		// wrong password.
		{ad("775"), KindLDAP, ResultInvalidCredentials, false, ""},
		{ad("52f"), KindLDAP, ResultInvalidCredentials, false, ""},
		{ad("52f"), KindUnknown, ResultInvalidCredentials, false, ""},
		{ad("568"), KindLDAP, ResultInvalidCredentials, false, ""},
		{ad("zzz"), KindActiveDirectory, ResultInvalidCredentials, false, ""},
		{ad("52d"), KindActiveDirectory, ResultInvalidCredentials, false, ""},
		// A password-policy control is not trusted from AD.
		{pp(49, ldapconn.PPolicyPasswordExpired), KindActiveDirectory, ResultInvalidCredentials, false, ""},
		// draft-behera: passwordExpired and changeAfterReset only after validation.
		{pp(49, ldapconn.PPolicyPasswordExpired), KindLDAP, ResultPasswordExpired, true, ""},
		{pp(0, ldapconn.PPolicyChangeAfterReset), KindLDAP, ResultMustChangePassword, true, ""},
		{pp(49, ldapconn.PPolicyChangeAfterReset), KindLDAP, ResultMustChangePassword, true, ""},
		{pp(49, ldapconn.PPolicyAccountLocked), KindLDAP, ResultAccountLocked, false, ""},
		{pp(49, ""), KindLDAP, ResultInvalidCredentials, false, ""},
		{&ldapconn.BindError{Code: 53}, KindLDAP, ResultLogonNotPermitted, false, ""},
		{&ldapconn.BindError{Code: 32}, KindLDAP, ResultNotFound, false, ""},
		{&ldapconn.BindError{Code: 51}, KindLDAP, ResultDirectoryDown, false, ""},
		{errors.New("network"), KindLDAP, ResultDirectoryDown, false, ""},
	}
	for _, c := range cases {
		got, verified, cause := mapBindResult(c.err, c.kind, true)
		if got != c.want || verified != c.verified || cause != c.cause {
			t.Fatalf("%v/%s = %s %v %q, want %s %v %q", c.err, c.kind, got, verified, cause, c.want, c.verified, c.cause)
		}
		// ldap.trust_account_state_codes=false: no AD sub-code proves the
		// password; the result code and cause are unchanged.
		got, verifiedOff, causeOff := mapBindResult(c.err, c.kind, false)
		wantOff := c.verified && (c.kind != KindActiveDirectory || c.err == nil)
		if got != c.want || verifiedOff != wantOff || causeOff != c.cause {
			t.Fatalf("trust off: %v/%s = %s %v %q, want %s %v %q", c.err, c.kind, got, verifiedOff, causeOff, c.want, wantOff, c.cause)
		}
	}
}

func TestPrimaryGroupSID(t *testing.T) {
	user := ldaptest.SID(21, 1001, 2002, 3003, 1105)
	got, ok := primaryGroupSID(user, 513)
	if !ok || !bytes.Equal(got, ldaptest.SID(21, 1001, 2002, 3003, 513)) {
		t.Fatalf("got %x", got)
	}
	for _, bad := range [][]byte{nil, {1}, {2, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0}, {1, 3, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0}} {
		if _, ok := primaryGroupSID(bad, 513); ok {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestThrottleCountsCooldownResetAndBound(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	th := newFailureThrottle(time.Minute, clock)
	b := Budget{MaxFailures: 3, Cooldown: 5 * time.Minute}
	k := th.key("CN=u")
	for range 3 {
		if _, ok := th.begin(k, b); !ok {
			t.Fatal("refused early")
		}
		th.end(k, true, false, b)
	}
	if wait, ok := th.begin(k, b); ok || wait != 5*time.Minute {
		t.Fatalf("not in cool-down: %v %v", wait, ok)
	}
	now = now.Add(5*time.Minute + time.Second)
	if _, ok := th.begin(k, b); !ok {
		t.Fatal("cool-down did not end")
	}
	th.end(k, false, true, b)
	if th.size() != 0 {
		t.Fatal("success did not clear the record")
	}
	// Failures outside the window do not accumulate.
	for range 2 {
		th.begin(k, b)
		th.end(k, true, false, b)
	}
	now = now.Add(2 * time.Minute)
	th.begin(k, b)
	th.end(k, true, false, b)
	if _, ok := th.begin(k, b); !ok {
		t.Fatal("failures outside the window counted")
	}
	th.end(k, false, false, b)
	// Key is a hash, never the DN; case-insensitive.
	if th.key("CN=U") != k {
		t.Fatal("DN case changes the key")
	}
	// Bound: a full table of users in cool-down refuses newcomers rather
	// than forgetting a cool-down; idle entries are evicted.
	small := newFailureThrottle(time.Minute, clock)
	sb := Budget{MaxFailures: 1, Cooldown: time.Minute}
	small.capacity = 2
	for _, dn := range []string{"a", "b"} {
		kk := small.key(dn)
		small.begin(kk, sb)
		small.end(kk, true, false, sb)
	}
	if _, ok := small.begin(small.key("c"), sb); ok {
		t.Fatal("full table of cool-downs admitted a newcomer")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := small.begin(small.key("c"), sb); !ok || small.size() > 2 {
		t.Fatalf("expired entries not evicted (size %d)", small.size())
	}
}

func TestThrottleConcurrentAttemptsCannotOvershoot(t *testing.T) {
	th := newFailureThrottle(time.Minute, time.Now)
	b := Budget{MaxFailures: 3, Cooldown: time.Minute}
	k := th.key("CN=u")
	var mu sync.Mutex
	admitted := 0
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := th.begin(k, b); ok {
				mu.Lock()
				admitted++
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
				th.end(k, true, false, b)
			}
		}()
	}
	wg.Wait()
	if admitted > 3 {
		t.Fatalf("%d attempts admitted with max_failures 3", admitted)
	}
}

func wantVerified(t *testing.T, label string, r verifyResp, result string, verified bool) {
	t.Helper()
	if r.Result != result || r.PasswordVerified == nil || *r.PasswordVerified != verified {
		pv := "missing"
		if r.PasswordVerified != nil {
			pv = map[bool]string{true: "true", false: "false"}[*r.PasswordVerified]
		}
		t.Fatalf("%s: result %s password_verified %s, want %s %v", label, r.Result, pv, result, verified)
	}
}

func TestPasswordVerifiedOnEveryResultAD(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 2} }})
	wantVerified(t, "ok", h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"}), ResultOK, true)
	provedBy := map[string]bool{"530": true, "531": true, "532": true, "533": true, "701": true, "773": true}
	for _, st := range ldaptest.StateUsers {
		r := h.ok(testclient.Input{Login: st.Login, Password: ldaptest.StatePass})
		if r.PasswordVerified == nil || *r.PasswordVerified != provedBy[st.Sub] {
			t.Fatalf("AD data %s: password_verified must be %v, got %+v", st.Sub, provedBy[st.Sub], r)
		}
	}
	wantVerified(t, "not_found", h.ok(testclient.Input{Login: "nobody", Password: "x"}), ResultNotFound, false)
	wantVerified(t, "ambiguous", h.ok(testclient.Input{Login: "dup@corp.example", Password: ldaptest.StatePass}), ResultAmbiguous, false)
	wantVerified(t, "wrong", h.ok(testclient.Input{Login: "ada", Password: "wrong"}), ResultInvalidCredentials, false)
	h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	wantVerified(t, "throttled", h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}), ResultThrottled, false)
	_ = h.ldap.Close()
	wantVerified(t, "unavailable", h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}), ResultDirectoryDown, false)
}

func TestPasswordVerifiedFromPasswordPolicyControl(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) {
		m["user_filter"] = "(objectClass=user)"
		m["auth"] = map[string]any{"max_failures": 50}
	}})
	wantVerified(t, "expired, right password", h.ok(testclient.Input{Login: "ppexpired", Password: ldaptest.StatePass}), ResultPasswordExpired, true)
	wantVerified(t, "expired, wrong password", h.ok(testclient.Input{Login: "ppexpired", Password: "wrong"}), ResultInvalidCredentials, false)
	wantVerified(t, "reset, right password", h.ok(testclient.Input{Login: "ppreset", Password: ldaptest.StatePass}), ResultMustChangePassword, true)
	wantVerified(t, "reset, wrong password", h.ok(testclient.Input{Login: "ppreset", Password: "wrong"}), ResultInvalidCredentials, false)
	wantVerified(t, "locked, right password", h.ok(testclient.Input{Login: "pplocked", Password: ldaptest.StatePass}), ResultAccountLocked, false)
	wantVerified(t, "locked, wrong password", h.ok(testclient.Input{Login: "pplocked", Password: "wrong"}), ResultAccountLocked, false)
	wantVerified(t, "ok", h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"}), ResultOK, true)
}

// baseReadsOf counts searches based at dn (reads of the user entry: the
// first read and each further memberOf range).
func baseReadsOf(ops []ldaptest.Op, dn string) int {
	n := 0
	for _, op := range ops {
		if op.Kind == "search" && strings.EqualFold(op.Base, dn) {
			n++
		}
	}
	return n
}

func TestDirectGroupsBeyondMaxValRange(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{manyGroups: 3200, farGroups: 3200,
		mutate: func(m map[string]any) { m["nested_group_limit"] = 5000 }})
	// Groups outside the base DN are known only from memberOf, which the
	// directory returns 1500 values at a time.
	r := h.ok(testclient.Input{Login: "far", Password: ldaptest.FarPass, Groups: "direct"})
	if r.Result != ResultOK || r.Groups == nil {
		t.Fatalf("%+v", r.Result)
	}
	seen := map[string]bool{}
	for _, g := range *r.Groups {
		seen[strings.ToLower(g.DN)] = true
	}
	for _, i := range []int{0, 1499, 1500, 2999, 3000, 3199} {
		dn := strings.ToLower(fmt.Sprintf("CN=FG%d,OU=Groups,DC=partner,DC=example", i))
		if !seen[dn] {
			t.Fatalf("group %d missing (%d groups)", i, len(*r.Groups))
		}
	}
	if len(*r.Groups) != 3201 || r.GroupsTruncated { // 3200 + Domain Users
		t.Fatalf("%d groups, truncated %v", len(*r.Groups), r.GroupsTruncated)
	}
	// One read of the user entry plus two further ranges (1500-2999, 3000-*).
	if n := baseReadsOf(h.ldap.Ops(), ldaptest.FarDN); n != 3 {
		t.Fatalf("user entry read %d times, want 3", n)
	}
	// A user in 3200 groups under the base DN: every group once.
	r = h.ok(testclient.Input{Login: "many", Password: ldaptest.ManyPass, Groups: "direct"})
	if len(*r.Groups) != 3201 || r.GroupsTruncated {
		t.Fatalf("many: %d groups, truncated %v", len(*r.Groups), r.GroupsTruncated)
	}
}

func TestDirectGroupsRangedTruncation(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{farGroups: 3200, mutate: func(m map[string]any) { m["nested_group_limit"] = 1600 }})
	r := h.ok(testclient.Input{Login: "far", Password: ldaptest.FarPass, Groups: "direct"})
	if len(*r.Groups) != 1600 || !r.GroupsTruncated {
		t.Fatalf("%d groups, truncated %v", len(*r.Groups), r.GroupsTruncated)
	}
	// It stops reading once past the limit: entry + one more range.
	if n := baseReadsOf(h.ldap.Ops(), ldaptest.FarDN); n != 2 {
		t.Fatalf("user entry read %d times, want 2", n)
	}
}

func TestRangeBounds(t *testing.T) {
	if l, hi, last := rangeBounds(";range=0-1499"); l != 0 || hi != 1499 || last {
		t.Fatal("0-1499")
	}
	if l, _, last := rangeBounds(";range=3000-*"); l != 3000 || !last {
		t.Fatal("3000-*")
	}
}
