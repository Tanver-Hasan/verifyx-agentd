package bridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
)

type fakeDir struct {
	mu      sync.Mutex
	pingErr error
	result  *ldapconn.SearchResult
	err     error
	calls   []ldapconn.SearchRequest
	closed  int
	// rootErr fails the rootDSE read; ncs are its naming contexts.
	rootErr   error
	ncs       []string
	rootReads int
}

func (d *fakeDir) RootDSE(context.Context, []string) (ldapconn.Entry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rootReads++
	if d.rootErr != nil {
		return ldapconn.Entry{}, d.rootErr
	}
	var vals [][]byte
	for _, nc := range d.ncs {
		vals = append(vals, []byte(nc))
	}
	return ldapconn.Entry{Attributes: []ldapconn.Attribute{{Name: "namingContexts", Values: vals}}}, nil
}

func (d *fakeDir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed++
	return nil
}

func (d *fakeDir) closeCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

func (d *fakeDir) Ping(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pingErr
}

func (d *fakeDir) Search(_ context.Context, req ldapconn.SearchRequest) (*ldapconn.SearchResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, req)
	if d.err != nil {
		return nil, d.err
	}
	if d.result == nil {
		return &ldapconn.SearchResult{}, nil
	}
	return d.result, nil
}

type harness struct {
	t    *testing.T
	srv  *Server
	dir  *fakeDir
	key  *ecdsa.PrivateKey
	iss  string
	logs *bytes.Buffer
	jti  atomic.Int64
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, nil)
}

func newHarnessWith(t *testing.T, rep Reporter) *harness {
	t.Helper()
	return newHarnessConfig(t, rep, nil)
}

// newHarnessConfig is newHarnessWith with mutate applied to the config
// document before it is parsed.
func newHarnessConfig(t *testing.T, rep Reporter, mutate func(m map[string]any)) *harness {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	}))
	t.Cleanup(jwks.Close)

	m := baseConfig(t)
	m["issuer"] = jwks.URL
	m["max_page_size"] = 100
	if mutate != nil {
		mutate(m)
	}
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	dir := &fakeDir{}
	srv, err := New(cfg, Deps{
		Logger:     slog.New(slog.NewJSONHandler(&lockedWriter{w: logs}, nil)),
		Version:    "1.2.3",
		Directory:  dir,
		JWKSClient: jwks.Client(),
		Reporter:   rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, srv: srv, dir: dir, key: key, iss: jwks.URL, logs: logs}
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (h *harness) token(method, path string, body []byte) string {
	h.t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.key},
		(&jose.SignerOptions{}).WithType(reqauth.TokenType).WithHeader("kid", "k1"))
	if err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	now := time.Now()
	tok, err := jwt.Signed(sig).Claims(map[string]any{
		"iss":         h.iss,
		"aud":         reqauth.AudiencePrefix + "conn_abc",
		"iat":         now.Unix(),
		"exp":         now.Add(60 * time.Second).Unix(),
		"jti":         fmt.Sprintf("j%d", h.jti.Add(1)),
		"htm":         method,
		"htu_path":    path,
		"body_sha256": base64.RawURLEncoding.EncodeToString(sum[:]),
	}).Serialize()
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func (h *harness) do(method, path string, body []byte, auth bool) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if auth {
		r.Header.Set("Authorization", "Bearer "+h.token(method, path, body))
	}
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, r)
	return w
}

func (h *harness) search(body any) *httptest.ResponseRecorder {
	b, err := json.Marshal(body)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.do(http.MethodPost, routeSearch, b, true)
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func TestHealthRequiresAuth(t *testing.T) {
	h := newHarness(t)
	w := h.do(http.MethodGet, routeHealth, nil, false)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	body := decode[errorBody](t, w)
	if body.Error != "unauthorized" || body.RequestID == "" || w.Header().Get("X-Request-Id") != body.RequestID {
		t.Fatalf("body = %+v", body)
	}
	if !strings.Contains(h.logs.String(), `"reason":"missing_authorization"`) {
		t.Fatalf("auth reason not logged: %s", h.logs.String())
	}
}

func TestHealthOK(t *testing.T) {
	h := newHarness(t)
	w := h.do(http.MethodGet, routeHealth, nil, true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	got := decode[healthResponse](t, w)
	if got.Status != "ok" || !got.LDAP.Reachable || got.LDAP.TLS != "ldaps" || got.LDAP.ServerName != "dc1.corp.example" || got.BridgeVersion != "1.2.3" {
		t.Fatalf("health = %+v", got)
	}
}

func TestHealthDegradedDoesNotLeak(t *testing.T) {
	h := newHarness(t)
	h.dir.pingErr = fmt.Errorf("%w: bind CN=svc-verifyx,OU=Service,DC=corp,DC=example: secret detail", ldapconn.ErrUnavailable)
	w := h.do(http.MethodGet, routeHealth, nil, true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	got := decode[healthResponse](t, w)
	if got.Status != "degraded" || got.LDAP.Reachable {
		t.Fatalf("health = %+v", got)
	}
	for _, leak := range []string{"svc-verifyx", "secret detail", "CN="} {
		if strings.Contains(w.Body.String(), leak) || strings.Contains(h.logs.String(), leak) {
			t.Fatalf("%q leaked in body or logs", leak)
		}
	}
}

func TestUnknownRoutesAre404(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/v1/search"},
		{http.MethodPost, "/v1/health"},
		{http.MethodGet, "/v1/verify-credentials"},
	} {
		if w := h.do(tc.method, tc.path, nil, true); w.Code != http.StatusNotFound {
			t.Fatalf("%s %s = %d", tc.method, tc.path, w.Code)
		}
	}
}

func TestRequestIDHandling(t *testing.T) {
	h := newHarness(t)
	r := httptest.NewRequest(http.MethodGet, routeHealth, nil)
	r.Header.Set("X-Request-Id", "req-abc-12345")
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Request-Id"); got != "req-abc-12345" {
		t.Fatalf("safe id not echoed: %q", got)
	}
	r.Header.Set("X-Request-Id", "bad id\r\n<script>")
	w = httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, r)
	if got := w.Header().Get("X-Request-Id"); got == "" || strings.ContainsAny(got, " <\r\n") {
		t.Fatalf("unsafe id echoed: %q", got)
	}
}

func TestSearchRejections(t *testing.T) {
	cases := []struct {
		name   string
		body   map[string]any
		reason string // logged reason; "" accepts any
	}{
		{"base dn outside configured base", map[string]any{"base_dn": "DC=other,DC=example", "scope": "sub", "filter": "(mail=*)"}, "base_dn_out_of_scope"},
		{"base dn that only string-prefixes", map[string]any{"base_dn": "DC=evilcorp,DC=example", "scope": "sub", "filter": "(mail=*)"}, "base_dn_out_of_scope"},
		{"base dn parent of configured base", map[string]any{"base_dn": "DC=example", "scope": "sub", "filter": "(mail=*)"}, "base_dn_out_of_scope"},
		{"disallowed attribute in filter", map[string]any{"scope": "sub", "filter": "(&(mail=*)(unicodePwd=*))"}, "filter_attribute_not_allowed"},
		{"disallowed attribute nested in not", map[string]any{"scope": "sub", "filter": "(!(userPassword=x))"}, "filter_attribute_not_allowed"},
		{"disallowed attribute in extensible match", map[string]any{"scope": "sub", "filter": "(description:1.2.840.113556.1.4.803:=2)"}, "filter_attribute_not_allowed"},
		{"dn attributes extensible match", map[string]any{"scope": "sub", "filter": "(cn:dn:=admin)"}, "dn_attributes_not_allowed"},
		{"extensible match without attribute", map[string]any{"scope": "sub", "filter": "(:1.2.840.113556.1.4.1941:=x)"}, ""},
		{"disallowed attribute in list", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"mail", "unicodePwd"}}, "attribute_not_allowed"},
		{"wildcard attribute in list", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"*"}}, "attribute_not_allowed"},
		{"malformed filter", map[string]any{"scope": "sub", "filter": "(mail=*"}, "malformed_filter"},
		{"empty filter", map[string]any{"scope": "sub", "filter": ""}, "bad_filter_length"},
		{"bad scope", map[string]any{"scope": "subtree", "filter": "(mail=*)"}, "bad_scope"},
		{"page size over cap", map[string]any{"scope": "sub", "filter": "(mail=*)", "page_size": 101}, "page_size_out_of_range"},
		{"negative page size", map[string]any{"scope": "sub", "filter": "(mail=*)", "page_size": -1}, "page_size_out_of_range"},
		{"unknown field", map[string]any{"scope": "sub", "filter": "(mail=*)", "size_limit": 0}, "malformed_json"},
		{"bad cursor", map[string]any{"scope": "sub", "filter": "(mail=*)", "cookie": "%%%"}, "bad_cursor"},
		{"raw ldap cookie as cursor", map[string]any{"scope": "sub", "filter": "(mail=*)", "cookie": "3q2+7w=="}, "bad_cursor"},
		{"other attribute option", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"userCertificate;binary"}}, "attribute_option_not_allowed"},
		{"range option on allowed attribute with other option", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"member;range=0-10;binary"}}, "attribute_option_not_allowed"},
		{"inverted range", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"member;range=10-5"}}, "attribute_option_not_allowed"},
		{"non-numeric range", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"member;range=a-*"}}, "attribute_option_not_allowed"},
		{"range on attribute not allow-listed", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"unicodePwd;range=0-*"}}, "attribute_not_allowed"},
		{"range option in filter", map[string]any{"scope": "sub", "filter": "(member;range=0-1=x)"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			w := h.search(tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s", w.Code, w.Body)
			}
			if got := decode[errorBody](t, w); got.Error != "invalid_request" {
				t.Fatalf("body = %+v", got)
			}
			if len(h.dir.calls) != 0 {
				t.Fatal("directory was called for a rejected request")
			}
			if tc.reason != "" && !strings.Contains(h.logs.String(), `"reason":"`+tc.reason+`"`) {
				t.Fatalf("expected reason %q in logs: %s", tc.reason, h.logs.String())
			}
		})
	}
}

func TestSearchSuccessCursorRoundTripAndGUID(t *testing.T) {
	prevCursor := "AAAAAAAAAAAAAAAAAAAAAA"
	nextCursor := "_____________________w"
	h := newHarness(t)
	guid := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	h.dir.result = &ldapconn.SearchResult{
		Entries: []ldapconn.Entry{{
			DN: "CN=Ada,OU=People,DC=corp,DC=example",
			Attributes: []ldapconn.Attribute{
				{Name: "objectguid", Values: [][]byte{guid}},
				{Name: "mail", Values: [][]byte{[]byte("ada@corp.example")}},
				{Name: "member;range=0-1499", Values: [][]byte{[]byte("CN=x")}},
				{Name: "unicodePwd", Values: [][]byte{[]byte("should never appear")}},
				{Name: "sn", Values: [][]byte{[]byte("not requested")}},
			},
		}},
		Cursor: nextCursor,
	}
	w := h.search(map[string]any{
		"base_dn":    "ou=people,dc=CORP,dc=example",
		"scope":      "one",
		"filter":     "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Staff,DC=corp,DC=example))",
		"attributes": []string{"objectGUID", "MAIL", "member"},
		"page_size":  50,
		"cookie":     prevCursor,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	got := decode[searchResponseBody](t, w)
	if got.Cookie != nextCursor {
		t.Fatalf("cookie = %q", got.Cookie)
	}
	if len(got.Entries) != 1 {
		t.Fatalf("entries = %d", len(got.Entries))
	}
	attrs := got.Entries[0].Attributes
	g := attrs["objectGUID"]
	if g.Encoding != "base64" || g.UUID != "00112233-4455-6677-8899-aabbccddeeff" || g.Values[0] != base64.StdEncoding.EncodeToString(guid) {
		t.Fatalf("objectGUID = %+v", g)
	}
	if attrs["mail"].Values[0] != "ada@corp.example" || attrs["mail"].Encoding != "" {
		t.Fatalf("mail = %+v", attrs["mail"])
	}
	if _, ok := attrs["member;range=0-1499"]; !ok {
		t.Fatalf("ranged member missing: %v", attrs)
	}
	for _, k := range []string{"unicodePwd", "sn"} {
		if _, ok := attrs[k]; ok {
			t.Fatalf("%s returned", k)
		}
	}
	call := h.dir.calls[0]
	if call.Cursor != prevCursor || call.PageSize != 50 || call.Scope != ldapconn.ScopeOne || call.MaxEntries != 50 {
		t.Fatalf("directory call = %+v", call)
	}
	if strings.Join(call.Attributes, ",") != "objectGUID,mail,member" {
		t.Fatalf("attributes = %v", call.Attributes)
	}
	if strings.Contains(h.logs.String(), "Ada") || strings.Contains(h.logs.String(), "Staff") {
		t.Fatal("DN or filter content logged")
	}
}

func TestSearchDefaultsBaseAndPageSize(t *testing.T) {
	h := newHarness(t)
	w := h.search(map[string]any{"scope": "sub", "filter": "(mail=*)"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	if got := decode[searchResponseBody](t, w); got.Cookie != "" || got.Entries == nil {
		t.Fatalf("body = %s", w.Body)
	}
	call := h.dir.calls[0]
	if call.BaseDN != "DC=corp,DC=example" || call.PageSize != 100 || len(call.Attributes) != len(DefaultAllowedAttributes) {
		t.Fatalf("call = %+v", call)
	}
}

func TestSearchDirectoryErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ldapconn.ErrUnavailable, http.StatusBadGateway, "directory_unavailable"},
		{ldapconn.ErrBindFailed, http.StatusBadGateway, "directory_unavailable"},
		{ldapconn.ErrResultTooLarge, http.StatusUnprocessableEntity, "result_too_large"},
		{errors.New("ldap: CN=leak"), http.StatusBadGateway, "directory_unavailable"},
	} {
		h := newHarness(t)
		h.dir.err = tc.err
		w := h.search(map[string]any{"scope": "sub", "filter": "(mail=*)"})
		if w.Code != tc.status || decode[errorBody](t, w).Error != tc.code {
			t.Fatalf("%v: status=%d body=%s", tc.err, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "CN=") {
			t.Fatal("error detail leaked")
		}
	}
}

func TestSearchTokenBoundToBody(t *testing.T) {
	h := newHarness(t)
	signed := []byte(`{"scope":"sub","filter":"(mail=a@corp.example)"}`)
	sent := []byte(`{"scope":"sub","filter":"(mail=*)"}`)
	r := httptest.NewRequest(http.MethodPost, routeSearch, bytes.NewReader(sent))
	r.Header.Set("Authorization", "Bearer "+h.token(http.MethodPost, routeSearch, signed))
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || len(h.dir.calls) != 0 {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestServeRefusesNonLoopbackListener(t *testing.T) {
	h := newHarness(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Avoid binding a real wildcard socket (firewall prompts on Windows):
	// present the listener as if it were bound to a LAN address.
	fake := &relabeled{Listener: ln, addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 7391}}
	if err := h.srv.ServeListener(context.Background(), fake); err == nil {
		t.Fatal("served on a non-loopback address")
	}
}

type relabeled struct {
	net.Listener
	addr net.Addr
}

func (r *relabeled) Addr() net.Addr { return r.addr }

func TestServeAndShutdown(t *testing.T) {
	h := newHarness(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.ServeListener(ctx, ln) }()
	resp, err := http.Get("http://" + ln.Addr().String() + routeHealth)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestSearchAcceptsRangedAttributeAndReturnsRangedName(t *testing.T) {
	h := newHarness(t)
	h.dir.result = &ldapconn.SearchResult{Entries: []ldapconn.Entry{{
		DN: "CN=Staff,OU=Groups,DC=corp,DC=example",
		Attributes: []ldapconn.Attribute{
			{Name: "member;range=1500-*", Values: [][]byte{[]byte("CN=a"), []byte("CN=b")}},
			{Name: "member;binary", Values: [][]byte{[]byte("dropped")}},
			{Name: "unicodePwd;range=0-*", Values: [][]byte{[]byte("never")}},
		},
	}}}
	w := h.search(map[string]any{
		"scope": "base", "filter": "(objectClass=group)",
		"base_dn":    "CN=Staff,OU=Groups,DC=corp,DC=example",
		"attributes": []string{"Member;Range=1500-*", "cn"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	if got := h.dir.calls[0].Attributes; strings.Join(got, ",") != "member;range=1500-*,cn" {
		t.Fatalf("attributes sent to LDAP = %v", got)
	}
	attrs := decode[searchResponseBody](t, w).Entries[0].Attributes
	ranged, ok := attrs["member;range=1500-*"]
	if !ok || len(ranged.Values) != 2 {
		t.Fatalf("ranged member not returned under its ranged name: %v", attrs)
	}
	if len(attrs) != 1 {
		t.Fatalf("unexpected attributes returned: %v", attrs)
	}
}

// The default user_filter and the VerifyX console's pre-provisioning lookup
// both use objectCategory, so the default allow-list must accept it in a
// filter (it was refused as filter_attribute_not_allowed against a real AD).
func TestSearchDefaultAllowListAcceptsObjectCategory(t *testing.T) {
	h := newHarness(t)
	h.dir.result = &ldapconn.SearchResult{}
	w := h.search(map[string]any{
		"scope":      "sub",
		"filter":     "(&(objectCategory=person)(objectClass=user)(|(userPrincipalName=ada@corp.example)(sAMAccountName=ada)))",
		"attributes": []string{"objectGUID", "userPrincipalName"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	if err := h.srv.checkFilter(DefaultUserFilter); err != nil {
		t.Fatalf("default user_filter refused by the default allow-list: %v", err)
	}
}

// Active Directory (seen on Windows Server 2025) answers a request for
// "member" on a group with more than MaxValRange members with an empty
// "member" attribute and "member;range=0-1499". Only the ranged one may be
// returned: an empty "member" reads as a group without members.
func TestSearchDropsEmptyAttributeBesideRangedOne(t *testing.T) {
	h := newHarness(t)
	h.dir.result = &ldapconn.SearchResult{Entries: []ldapconn.Entry{{
		DN: "CN=Staff,OU=Groups,DC=corp,DC=example",
		Attributes: []ldapconn.Attribute{
			{Name: "cn", Values: [][]byte{[]byte("Staff")}},
			{Name: "member", Values: [][]byte{}},
			{Name: "member;range=0-1499", Values: [][]byte{[]byte("CN=a"), []byte("CN=b")}},
		},
	}}}
	w := h.search(map[string]any{
		"scope": "base", "filter": "(objectClass=group)",
		"base_dn":    "CN=Staff,OU=Groups,DC=corp,DC=example",
		"attributes": []string{"member", "cn"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	attrs := decode[searchResponseBody](t, w).Entries[0].Attributes
	if _, ok := attrs["member"]; ok {
		t.Fatalf("empty member returned beside the ranged one: %v", attrs)
	}
	if r, ok := attrs["member;range=0-1499"]; !ok || len(r.Values) != 2 {
		t.Fatalf("ranged member missing: %v", attrs)
	}
	if c, ok := attrs["cn"]; !ok || len(c.Values) != 1 {
		t.Fatalf("cn missing: %v", attrs)
	}
}

func TestSplitAttribute(t *testing.T) {
	for in, want := range map[string]string{
		"member":                    "member|",
		"member;range=0-1499":       "member|;range=0-1499",
		"member;RANGE=1500-*":       "member|;range=1500-*",
		"member;range=5-5":          "member|;range=5-5",
		"member;range=0-4294967295": "member|;range=0-4294967295",
	} {
		base, opt, err := splitAttribute(in)
		if err != nil || base+"|"+opt != want {
			t.Fatalf("%s: got %q %q %v, want %s", in, base, opt, err, want)
		}
	}
	for _, bad := range []string{"member;range=10-5", "member;range=-5", "member;range=1-", "member;range=01234567890-*", "member;lang-en", "member;range=0-1;x", "member;"} {
		if _, _, err := splitAttribute(bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestSearchCursorErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ldapconn.ErrCursorExpired, http.StatusGone, "cursor_expired"},
		{ldapconn.ErrCursorMismatch, http.StatusBadRequest, "invalid_request"},
		{ldapconn.ErrCursorBusy, http.StatusConflict, "cursor_busy"},
		{ldapconn.ErrTooManyCursors, http.StatusServiceUnavailable, "too_many_cursors"},
	} {
		h := newHarness(t)
		h.dir.err = tc.err
		w := h.search(map[string]any{"scope": "sub", "filter": "(mail=*)", "cookie": "AAAAAAAAAAAAAAAAAAAAAA"})
		if w.Code != tc.status || decode[errorBody](t, w).Error != tc.code {
			t.Fatalf("%v: status=%d body=%s", tc.err, w.Code, w.Body)
		}
	}
}

func TestServeShutdownClosesDirectory(t *testing.T) {
	h := newHarness(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.ServeListener(ctx, ln) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
	if h.dir.closeCount() != 1 {
		t.Fatalf("directory closed %d times on shutdown, want 1", h.dir.closeCount())
	}
}
