package console

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

var getPages = []string{"/", "/connection", "/directory", "/activity", "/routes", "/keys", "/checks", "/logs", "/bundle", "/config"}

func TestOneTimeCodeIsSingleUseAndRotates(t *testing.T) {
	h := newHarness(t)
	first := h.code()
	if len(first) != 64 {
		t.Fatalf("code %q", first)
	}
	if r := h.loginWith(first); r.code != http.StatusSeeOther {
		t.Fatalf("first login = %d", r.code)
	}
	second := h.code()
	if second == first {
		t.Fatal("console.token still holds the used code")
	}
	h.cookies = map[string]*http.Cookie{}
	if r := h.loginWith(first); r.code != http.StatusUnauthorized || !strings.Contains(r.body, "not valid") {
		t.Fatalf("reused code = %d", r.code)
	}
	if _, ok := h.cookies[h.srv.cookieName]; ok {
		t.Fatal("a reused code produced a session cookie")
	}
	if r := h.loginWith(second); r.code != http.StatusSeeOther {
		t.Fatalf("new code = %d", r.code)
	}
	// Whitespace from copy and paste is ignored.
	h.cookies = map[string]*http.Cookie{}
	third := h.code()
	if r := h.loginWith(" " + third[:32] + " " + third[32:] + "\n"); r.code != http.StatusSeeOther {
		t.Fatalf("code with spaces = %d", r.code)
	}
	if info, err := os.Stat(h.srv.TokenPath()); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("token file: %v %v", info, err)
	}
}

func TestLoginByQueryStringIsNotOffered(t *testing.T) {
	h := newHarness(t)
	r := h.get("/login?code=" + h.code())
	if r.code != http.StatusOK || h.cookies[h.srv.cookieName] != nil {
		t.Fatalf("GET with a code signed in: %d", r.code)
	}
	if r := h.get("/"); r.code != http.StatusSeeOther {
		t.Fatalf("overview without a session = %d", r.code)
	}
}

func TestLoginCookieAndSessionCookieAttributes(t *testing.T) {
	h := newHarness(t)
	h.login()
	c := h.cookies[h.srv.cookieName]
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Secure || len(c.Value) != 64 {
		t.Fatalf("session cookie = %+v", c)
	}
	if _, ok := h.cookies[h.srv.loginCookieName()]; ok {
		t.Fatal("sign-in form cookie not cleared after login")
	}
	// The server keeps only a digest.
	h.srv.mu.Lock()
	defer h.srv.mu.Unlock()
	if _, ok := h.srv.sessions[digest(c.Value)]; !ok || len(h.srv.sessions) != 1 {
		t.Fatal("session not stored by digest")
	}
}

func TestLoginRequiresTheFormToken(t *testing.T) {
	h := newHarness(t)
	code := h.code()
	r := h.do(req{method: http.MethodPost, path: "/login", form: url.Values{"code": {code}}})
	if r.code != http.StatusForbidden {
		t.Fatalf("login without form token = %d", r.code)
	}
	h.get("/login")
	r = h.do(req{method: http.MethodPost, path: "/login", form: url.Values{"code": {code}, "login_token": {strings.Repeat("a", 64)}}})
	if r.code != http.StatusForbidden {
		t.Fatalf("login with wrong form token = %d", r.code)
	}
	if h.code() != code {
		t.Fatal("refused requests consumed the code")
	}
}

func TestLoginRateLimit(t *testing.T) {
	h := newHarness(t)
	for i := range MaxLoginFailures {
		if r := h.loginWith(strings.Repeat("0", 64)); r.code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d", i, r.code)
		}
	}
	good := h.code()
	if r := h.loginWith(good); r.code != http.StatusTooManyRequests {
		t.Fatalf("correct code during lockout = %d", r.code)
	}
	h.clock.advance(LoginLockout + time.Second)
	if r := h.loginWith(good); r.code != http.StatusSeeOther {
		t.Fatalf("after lockout = %d", r.code)
	}
	// Failures spread over more than the window do not lock.
	h.cookies = map[string]*http.Cookie{}
	for range MaxLoginFailures + 2 {
		h.loginWith("wrong")
		h.clock.advance(LoginFailureWindow / 3)
	}
	if r := h.loginWith(h.code()); r.code != http.StatusSeeOther {
		t.Fatalf("slow failures locked sign-in: %d", r.code)
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.clock.advance(SessionIdle - time.Second)
	if r := h.get("/"); r.code != http.StatusOK {
		t.Fatalf("within idle = %d", r.code)
	}
	h.clock.advance(SessionIdle)
	if r := h.get("/"); r.code != http.StatusSeeOther || r.header.Get("Location") != "/login?m=expired" {
		t.Fatalf("after idle = %d %s", r.code, r.header.Get("Location"))
	}
	if r := h.get("/login?m=expired"); !strings.Contains(r.body, "session ended") {
		t.Fatal("expired message missing")
	}

	h.cookies = map[string]*http.Cookie{}
	h.login()
	for elapsed := time.Duration(0); elapsed < SessionLifetime; elapsed += 10 * time.Minute {
		h.clock.advance(10 * time.Minute)
		h.get("/config")
	}
	if r := h.get("/"); r.code != http.StatusSeeOther {
		t.Fatalf("after the absolute lifetime = %d", r.code)
	}
}

func TestSessionBoundAndLogout(t *testing.T) {
	h := newHarness(t)
	var jars []map[string]*http.Cookie
	for range MaxSessions + 1 {
		h.cookies = map[string]*http.Cookie{}
		h.login()
		h.clock.advance(time.Second)
		jars = append(jars, h.cookies)
	}
	h.srv.mu.Lock()
	n := len(h.srv.sessions)
	h.srv.mu.Unlock()
	if n != MaxSessions {
		t.Fatalf("%d sessions", n)
	}
	h.cookies = jars[0]
	if r := h.get("/"); r.code != http.StatusSeeOther {
		t.Fatal("the least recently used session was not evicted")
	}
	h.cookies = jars[len(jars)-1]
	csrf := h.csrf()
	if r := h.post("/logout", csrf, nil); r.code != http.StatusSeeOther || r.header.Get("Location") != "/login?m=out" {
		t.Fatalf("logout = %d", r.code)
	}
	h.cookies = jars[len(jars)-1] // replay the old cookie
	if r := h.get("/"); r.code != http.StatusSeeOther {
		t.Fatal("session usable after logout")
	}
}

func TestHostPinning(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	_, port, _ := strings.Cut(h.srv.Addr(), ":")
	for _, host := range []string{"evil.example:" + port, "127.0.0.1:1", "localhost", "127.0.0.1", "LOCALHOST:" + port, "127.0.0.1." + ":" + port} {
		for _, r := range []req{
			{method: http.MethodGet, path: "/", host: host},
			{method: http.MethodGet, path: "/login", host: host},
			{method: http.MethodGet, path: "/static/console.css", host: host},
			{method: http.MethodPost, path: "/routes/sync", host: host, form: url.Values{"csrf": {csrf}}},
		} {
			if got := h.do(r); got.code != http.StatusForbidden {
				t.Errorf("%s %s Host %q = %d", r.method, r.path, host, got.code)
			}
		}
	}
	for _, host := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port} {
		if got := h.do(req{method: http.MethodGet, path: "/", host: host}); got.code != http.StatusOK {
			t.Errorf("Host %q = %d", host, got.code)
		}
	}
	if h.syncs.Load() != 0 {
		t.Fatal("a refused request ran an action")
	}
}

func TestCSRFDecisionMatrix(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	self := "http://" + h.srv.Addr()
	_, port, _ := strings.Cut(h.srv.Addr(), ":")
	cases := []struct {
		site, origin string
		allowed      bool
	}{
		{"same-origin", "", true},
		{"same-origin", self, true},
		{"same-origin", "http://evil.example", false},
		{"same-origin", "null", true}, // Chromium under Referrer-Policy: no-referrer
		{"none", "", true},
		{"none", self, true},
		{"none", "null", true},
		{"none", "http://evil.example", false},
		{"same-site", "null", false},
		{"cross-site", "null", false},
		{"same-site", "", false},
		{"same-site", "http://127.0.0.1:" + port + "0", false},
		{"cross-site", "", false},
		{"cross-site", self, false},
		{"bogus", self, false},
		{"", self, true},
		{"", "", true},
		{"", "http://evil.example", false},
		{"", "null", false},
		{"", "http://localhost:" + port, false}, // Origin must match the Host used
		{"", "https://" + h.srv.Addr(), false},
	}
	for _, tc := range cases {
		h.clock.advance(11 * time.Second) // stay clear of the sync rate limit
		headers := map[string]string{}
		if tc.site != "" {
			headers["Sec-Fetch-Site"] = tc.site
		}
		if tc.origin != "" {
			headers["Origin"] = tc.origin
		}
		before := h.syncs.Load()
		r := h.do(req{method: http.MethodPost, path: "/routes/sync", form: url.Values{"csrf": {csrf}}, headers: headers})
		ran := h.syncs.Load() > before
		if tc.allowed != (r.code == http.StatusSeeOther) || ran != tc.allowed {
			t.Errorf("Sec-Fetch-Site %q Origin %q: %d ran=%v, want allowed=%v", tc.site, tc.origin, r.code, ran, tc.allowed)
		}
	}
	// The synchronizer token is required even with a perfect origin.
	for _, form := range []url.Values{{}, {"csrf": {"wrong"}}, {"csrf": {csrf, csrf}}, {"csrf": {strings.ToUpper(csrf)}}} {
		h.clock.advance(11 * time.Second)
		r := h.do(req{method: http.MethodPost, path: "/routes/sync", form: form, headers: map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": self}})
		if r.code != http.StatusForbidden {
			t.Errorf("csrf %v = %d", form, r.code)
		}
	}
	// Another session's token does not work.
	other := newHarness(t)
	otherCSRF := other.login()
	h.clock.advance(11 * time.Second)
	if r := h.post("/routes/sync", otherCSRF, nil); r.code != http.StatusForbidden {
		t.Fatalf("foreign token = %d", r.code)
	}
}

func TestNonFormBodiesAndOversizedBodiesAreRefused(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	r := h.do(req{method: http.MethodPost, path: "/routes/sync", form: url.Values{"csrf": {csrf}}, headers: map[string]string{"Content-Type": "application/json"}})
	if r.code != http.StatusUnsupportedMediaType {
		t.Fatalf("json body = %d", r.code)
	}
	big := url.Values{"csrf": {csrf}, "pad": {strings.Repeat("a", maxBodyBytes)}}
	if r := h.do(req{method: http.MethodPost, path: "/routes/sync", form: big}); r.code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d", r.code)
	}
	if h.syncs.Load() != 0 {
		t.Fatal("refused body ran an action")
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	responses := map[string]resp{
		"overview":   h.get("/"),
		"css":        h.get("/static/console.css"),
		"not found":  h.get("/nope"),
		"405":        h.do(req{method: http.MethodPut, path: "/"}),
		"bad host":   h.do(req{method: http.MethodGet, path: "/", host: "evil.example"}),
		"redirect":   h.post("/routes/sync", csrf, nil),
		"csrf fail":  h.post("/routes/sync", "", nil),
		"login page": h.do(req{method: http.MethodGet, path: "/login", noJar: true}),
	}
	for name, r := range responses {
		for k, v := range securityHeaders {
			if r.header.Get(k) != v {
				t.Errorf("%s: %s = %q", name, k, r.header.Get(k))
			}
		}
		for k := range r.header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s: CORS header %s", name, k)
			}
		}
	}
	if !strings.Contains(responses["css"].header.Get("Content-Type"), "text/css") {
		t.Fatal("css content type")
	}
}

func TestMethodsPathsAndListenerSeparation(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	if r := h.do(req{method: http.MethodPost, path: "/", form: url.Values{"csrf": {csrf}}}); r.code != http.StatusMethodNotAllowed || r.header.Get("Allow") != "GET" {
		t.Fatalf("POST / = %d allow %q", r.code, r.header.Get("Allow"))
	}
	if r := h.get("/routes/sync"); r.code != http.StatusMethodNotAllowed || r.header.Get("Allow") != "POST" {
		t.Fatalf("GET /routes/sync = %d", r.code)
	}
	for _, p := range []string{"/v1/health", "/v1/search", "/v1/verify-credentials", "/status", "/events", "/healthz", "/readyz", "/export", "/static/", "/debug/pprof/", "/login/", "/checks/"} {
		if r := h.get(p); r.code != http.StatusNotFound {
			t.Errorf("GET %s = %d", p, r.code)
		}
		if r := h.post(p, csrf, nil); r.code != http.StatusNotFound {
			t.Errorf("POST %s = %d", p, r.code)
		}
	}
}

func TestGETNeverChangesState(t *testing.T) {
	h := newHarness(t)
	h.login()
	before := len(h.reg.Events())
	for _, p := range append(getPages, "/?refresh=10", "/logs?level=info&event=agentd&page=1", "/routes?m=ok", "/checks?m=busy") {
		if r := h.get(p); r.code != http.StatusOK {
			t.Fatalf("GET %s = %d", p, r.code)
		}
	}
	if h.syncs.Load()+h.checks.Load()+h.bundles.Load() != 0 || len(h.dir.calls) != 0 {
		t.Fatalf("GET ran an action: syncs=%d checks=%d bundles=%d dir=%d", h.syncs.Load(), h.checks.Load(), h.bundles.Load(), len(h.dir.calls))
	}
	for _, e := range h.reg.Events()[before:] {
		if e.Event == "agentd_console_action" {
			t.Fatalf("GET logged an action: %+v", e)
		}
	}
}

func TestEveryPageIsWellFormed(t *testing.T) {
	h := newHarness(t)
	wellFormed(t, "login", h.do(req{method: http.MethodGet, path: "/login", noJar: true}).body)
	csrf := h.login()
	h.post("/checks/run", csrf, nil)
	for _, p := range append(getPages, "/nope", "/?refresh=30") {
		wellFormed(t, p, h.get(p).body)
	}
	r := h.post("/directory/test", csrf, url.Values{"filter": {"(objectClass=*)"}, "scope": {"sub"}})
	wellFormed(t, "directory test", r.body)
	wellFormed(t, "no-bridge directory", newHarnessLoggedIn(t, options{noDirectory: true}).get("/directory").body)
}

func newHarnessLoggedIn(t *testing.T, o options) *harness {
	h := newHarness(t, o)
	h.login()
	return h
}

func TestUntrustedValuesAreEscaped(t *testing.T) {
	h := newHarness(t)
	xss := `<script>alert(1)</script>`
	h.routes = []allowlist.Route{{RouteName: xss, Upstream: "http://x/" + xss, Kind: "agent", Allow: allowlist.Allow{Paths: []string{xss}}}}
	h.reg.Ring().Add(status.Event{Time: time.Now(), Level: "warn", Event: "agentd_test", Fields: map[string]any{"reason": xss}})
	h.dir.result = &ldapconn.SearchResult{Entries: []ldapconn.Entry{{DN: "CN=" + xss + ",DC=corp,DC=example", Attributes: []ldapconn.Attribute{
		{Name: "cn", Values: [][]byte{[]byte(xss)}},
		{Name: "memberOf", Values: [][]byte{[]byte("CN=" + xss + ",DC=corp,DC=example")}},
	}}}}
	csrf := h.login()
	pages := map[string]string{
		"routes": h.get("/routes").body,
		"logs":   h.get("/logs").body,
		"test":   h.post("/directory/test", csrf, url.Values{"filter": {"(cn=*)"}, "scope": {"sub"}}).body,
		"lookup": h.post("/directory/lookup", csrf, url.Values{"attribute": {"cn"}, "value": {xss}}).body,
	}
	for name, body := range pages {
		if strings.Contains(body, "<script") || strings.Contains(body, "alert(1)</") {
			t.Errorf("%s renders raw markup", name)
		}
		if !strings.Contains(body, "&lt;script&gt;") {
			t.Errorf("%s does not show the escaped value", name)
		}
	}
}

func TestNoSecretIsEverRendered(t *testing.T) {
	h := newHarness(t)
	// Secrets the agent holds or has seen, in every place a careless change
	// could leak them from.
	statusToken := strings.Repeat("5", 64)
	_ = os.WriteFile(filepath.Join(h.stateDir, "status.token"), []byte(`{"addr":"127.0.0.1:7393","token":"`+statusToken+`"}`), 0o600)
	_ = config.Save(filepath.Join(h.stateDir, "state.json"), &config.State{ConnectorID: "conn_test", TunnelToken: fakeTunnel, AgentToken: fakeAgentToken, ControlPlane: "https://cp.example"})
	h.reg.Ring().Add(status.Event{Event: "agentd_careless", Fields: map[string]any{"token": fakeTunnel, "authorization": fakeJWT, "filter": fakeFilter, "dn": fakeBindDN}})
	h.reg.BridgeAuth(false, "bad_aud")
	csrf := h.login()
	code := h.code()
	session := h.cookies[h.srv.cookieName].Value
	h.post("/checks/run", csrf, nil)
	h.post("/directory/certificate", csrf, nil)

	secrets := []string{fakeBindPW, fakeBindDN, "FAKE-BIND-DN-CONSOLE", fakeTunnel, fakeAgentToken, fakeJWT, fakeFilter, code, session, statusToken}
	paths := append(getPages, "/login", "/nope", "/logs?level=warn", "/?refresh=10")
	for _, p := range paths {
		r := h.get(p)
		var hdr strings.Builder
		for k, v := range r.header {
			hdr.WriteString(k + ": " + strings.Join(v, ",") + "\n")
		}
		for _, s := range secrets {
			if strings.Contains(r.body, s) || strings.Contains(hdr.String(), s) {
				t.Errorf("GET %s exposes %q", p, s[:min(len(s), 20)])
			}
		}
	}
	// The configuration page names the password source but never the password.
	cfg := h.get("/config").body
	if !strings.Contains(cfg, "file") || !strings.Contains(cfg, "DC=corp,DC=example") {
		t.Fatalf("config page:\n%s", cfg)
	}
}

func TestActionsAreLoggedWithoutInputs(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	lookupValue := "FAKE-LOOKED-UP-USER"
	testFilter := "(cn=FAKE-TEST-FILTER)"
	h.post("/routes/sync", csrf, nil)
	h.post("/checks/run", csrf, nil)
	h.post("/directory/test", csrf, url.Values{"filter": {testFilter}, "scope": {"sub"}})
	h.post("/directory/lookup", csrf, url.Values{"attribute": {"sAMAccountName"}, "value": {lookupValue}})
	h.post("/bundle", csrf, nil)
	h.post("/logout", csrf, nil)

	got := map[string]string{}
	for _, e := range h.reg.Events() {
		if e.Event == "agentd_console_action" {
			got[e.Fields["action"].(string)] = e.Fields["outcome"].(string)
		}
	}
	for _, a := range []string{"login", "routes_sync", "checks_run", "directory_test", "directory_lookup", "bundle_download", "logout"} {
		if got[a] == "" {
			t.Errorf("action %s not logged: %v", a, got)
		}
	}
	ring, _ := json.Marshal(h.reg.Events())
	for _, s := range []string{lookupValue, "FAKE-TEST-FILTER", fakeBindPW} {
		if strings.Contains(h.logs.String(), s) || strings.Contains(string(ring), s) {
			t.Errorf("%q reached the logs or the event ring", s)
		}
	}
}

func TestDirectoryLookupEscapesInput(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	value := "a*b(c)d\\e\x00f"
	r := h.post("/directory/lookup", csrf, url.Values{"attribute": {"sAMAccountName"}, "value": {value}})
	if r.code != http.StatusOK {
		t.Fatalf("lookup = %d %s", r.code, r.body)
	}
	if got := h.dir.last().Filter; got != `(sAMAccountName=a\2ab\28c\29d\5ce\00f)` {
		t.Fatalf("filter sent = %q", got)
	}
	if !h.dir.last().SinglePage {
		t.Fatal("console search may open a cursor")
	}
	// Not a sign-in attribute: refused before the directory.
	n := len(h.dir.calls)
	if r := h.post("/directory/lookup", csrf, url.Values{"attribute": {"memberOf"}, "value": {"x"}}); r.code != http.StatusBadRequest {
		t.Fatalf("memberOf lookup = %d", r.code)
	}
	if r := h.post("/directory/lookup", csrf, url.Values{"attribute": {"sAMAccountName"}, "value": {""}}); r.code != http.StatusBadRequest {
		t.Fatalf("empty lookup = %d", r.code)
	}
	if len(h.dir.calls) != n {
		t.Fatal("invalid lookup reached the directory")
	}
}

func TestDirectoryTestUsesBridgeValidation(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	for _, f := range []string{"(unicodePwd=*)", "(cn:dn:=x)", "(cn=*", ""} {
		r := h.post("/directory/test", csrf, url.Values{"filter": {f}, "scope": {"sub"}})
		if r.code != http.StatusBadRequest {
			t.Errorf("filter %q = %d", f, r.code)
		}
	}
	if r := h.post("/directory/test", csrf, url.Values{"filter": {"(cn=*)"}, "scope": {"everything"}}); r.code != http.StatusBadRequest {
		t.Fatalf("bad scope = %d", r.code)
	}
	if r := h.post("/directory/test", csrf, url.Values{"filter": {"(cn=*)"}}); r.code != http.StatusBadRequest {
		t.Fatalf("missing scope = %d", r.code)
	}
	if len(h.dir.calls) != 0 {
		t.Fatalf("rejected queries reached the directory: %+v", h.dir.calls)
	}
	entries := make([]ldapconn.Entry, 8)
	for i := range entries {
		entries[i] = ldapconn.Entry{DN: "CN=u" + string(rune('a'+i)) + ",DC=corp,DC=example"}
	}
	h.dir.result = &ldapconn.SearchResult{Entries: entries, More: true}
	r := h.post("/directory/test", csrf, url.Values{"filter": {"(objectClass=*)"}, "scope": {"one"}})
	if r.code != http.StatusOK || !strings.Contains(r.body, "8 entries on the first page, and the directory has more") {
		t.Fatalf("test query = %d %s", r.code, r.body)
	}
	if strings.Count(r.body, "<caption><code>CN=u") != shownEntries {
		t.Fatal("more than 5 entries shown")
	}
	if got := h.dir.last(); got.BaseDN != "DC=corp,DC=example" || got.PageSize != testPageSize || !got.SinglePage {
		t.Fatalf("request = %+v", got)
	}
}

func TestDirectoryToolsAreRateLimited(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	codes := map[int]int{}
	for range 12 {
		r := h.post("/directory/test", csrf, url.Values{"filter": {"(cn=*)"}, "scope": {"sub"}})
		codes[r.code]++
	}
	if codes[http.StatusOK] != 10 || codes[http.StatusTooManyRequests] != 2 {
		t.Fatalf("codes = %v", codes)
	}
}

func TestDirectoryPageOffWithoutBridge(t *testing.T) {
	h := newHarnessLoggedIn(t, options{noDirectory: true})
	if r := h.get("/directory"); r.code != http.StatusNotFound {
		t.Fatalf("directory without bridge = %d", r.code)
	}
	if strings.Contains(h.get("/").body, `href="/directory"`) {
		t.Fatal("navigation links to the directory page")
	}
}

func TestChecksRunOneAtATime(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	h.block = make(chan struct{})
	done := make(chan resp)
	go func() { done <- h.post("/checks/run", csrf, nil) }()
	for h.checks.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	r := h.post("/checks/run", csrf, nil)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/checks?m=busy" {
		t.Fatalf("second run = %d %s", r.code, r.header.Get("Location"))
	}
	close(h.block)
	if first := <-done; first.code != http.StatusSeeOther || first.header.Get("Location") != "/checks" {
		t.Fatalf("first run = %d", first.code)
	}
	page := h.get("/checks").body
	if !strings.Contains(page, "control_plane_https") || !strings.Contains(page, "sync NTP") || !strings.Contains(page, "1 with warnings") {
		t.Fatalf("checks page:\n%s", page)
	}
	if h.checks.Load() != 1 {
		t.Fatalf("checks ran %d times", h.checks.Load())
	}
}

func TestRoutesPageAndSyncRateLimit(t *testing.T) {
	h := newHarness(t)
	csrf := h.login()
	if r := h.get("/routes"); !strings.Contains(r.body, "crm") || !strings.Contains(r.body, "http://10.0.0.5:8080") {
		t.Fatal("routes page misses the route")
	}
	if r := h.post("/routes/sync", csrf, nil); r.header.Get("Location") != "/routes?m=ok" {
		t.Fatalf("sync = %s", r.header.Get("Location"))
	}
	if r := h.post("/routes/sync", csrf, nil); r.header.Get("Location") != "/routes?m=limited" {
		t.Fatalf("second sync = %s", r.header.Get("Location"))
	}
	if h.syncs.Load() != 1 {
		t.Fatalf("syncs = %d", h.syncs.Load())
	}
	if r := h.get("/routes?m=<b>"); r.code != http.StatusBadRequest {
		t.Fatalf("unknown notice = %d", r.code)
	}
}

func TestLogsFilterAndPagination(t *testing.T) {
	h := newHarness(t)
	for i := range 120 {
		lvl := "info"
		if i%2 == 0 {
			lvl = "warn"
		}
		h.reg.Ring().Add(status.Event{Time: time.Unix(int64(i), 0), Level: lvl, Event: "agentd_e" + string(rune('a'+i%3))})
	}
	h.login()
	r := h.get("/logs?level=warn&event=agentd_ea")
	if r.code != http.StatusOK || !strings.Contains(r.body, "event(s), page 1 of 1") {
		t.Fatalf("filtered logs = %d", r.code)
	}
	if strings.Contains(r.body, "<td>info</td>") || strings.Contains(r.body, "<code>agentd_eb</code>") || !strings.Contains(r.body, "<code>agentd_ea</code>") {
		t.Fatal("filter not applied")
	}
	all := h.get("/logs")
	if !strings.Contains(all.body, "page 1 of 3") || !strings.Contains(all.body, "/logs?page=2") {
		t.Fatalf("pagination: %s", all.body[:min(len(all.body), 200)])
	}
	for _, bad := range []string{"/logs?level=trace", "/logs?event=Bad-Name", "/logs?page=0", "/logs?page=x"} {
		if r := h.get(bad); r.code != http.StatusBadRequest {
			t.Errorf("%s = %d", bad, r.code)
		}
	}
	if r := h.get("/?refresh=5"); r.code != http.StatusBadRequest {
		t.Fatalf("bad refresh = %d", r.code)
	}
	if r := h.get("/?refresh=30"); !strings.Contains(r.body, `<meta http-equiv="refresh" content="30">`) {
		t.Fatal("refresh meta missing")
	}
}

func TestOverviewExplainsReasons(t *testing.T) {
	h := newHarness(t)
	h.reg.HeartbeatResult(0, "connect_failed")
	h.login()
	body := h.get("/").body
	for _, code := range []string{status.ReasonTunnelNotRunning, status.ReasonHeartbeatFailing} {
		e := status.Explain(code)
		if !strings.Contains(body, code) || !strings.Contains(body, e.Action) {
			t.Errorf("overview misses %s", code)
		}
	}
	// The verdict names the first failing hop and its next step.
	if !strings.Contains(body, "Failing hop: "+status.HopNetwork) {
		t.Error("verdict does not name the failing hop")
	}
	for _, area := range []string{`href="/connection"`, `href="/routes"`, `href="/directory"`, `href="/activity"`, `href="/keys"`, `href="/checks"`} {
		if !strings.Contains(body, area) {
			t.Errorf("area link %s missing", area)
		}
	}
	conn := h.get("/connection").body
	if !strings.Contains(conn, "unknown (no answer yet, or an older control plane)") || !strings.Contains(conn, "not measured yet") {
		t.Fatal("connection page misses the health report or clock skew")
	}
	h.reg.HealthReportResult("stored")
	h.reg.ClockSkew(-3 * time.Second)
	if body := h.get("/connection").body; !strings.Contains(body, "stored by the control plane") || !strings.Contains(body, "-3 s (this host minus the control plane)") {
		t.Fatal("health report or skew not shown")
	}
	if !strings.Contains(body, "Overall: down") || !strings.Contains(body, "conn_test") {
		t.Fatal("header misses the overall state or connector")
	}
}

func TestBundleDownloadIsPostAndHasNoSecrets(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	_ = config.Save(statePath, &config.State{ConnectorID: "conn_test", TunnelToken: fakeTunnel, AgentToken: fakeAgentToken, ControlPlane: "https://127.0.0.1:1"})
	pw := filepath.Join(dir, "pw")
	_ = os.WriteFile(pw, []byte(fakeBindPW), 0o600)
	raw, _ := json.Marshal(map[string]any{"issuer": "https://127.0.0.1:1", "connector_id": "conn_test",
		"timeouts": map[string]string{"dial": "1s", "tls_handshake": "1s", "operation": "1s"},
		"ldap":     map[string]any{"url": "ldaps://127.0.0.1:1", "bind_dn": fakeBindDN, "bind_password_file": pw, "base_dn": "DC=corp,DC=example"}})
	bridgePath := filepath.Join(dir, "bridge.json")
	_ = os.WriteFile(bridgePath, raw, 0o600)

	var h *harness
	h = newHarness(t, options{writeBundle: func(ctx context.Context, w io.Writer) error {
		h.bundles.Add(1)
		return bundle.Write(ctx, w, bundle.Options{Version: "1.2.3", StatePath: statePath, BridgeConfig: bridgePath,
			Transport: filepath.Join(dir, "none"), Source: h.reg, Doctor: doctor.Options{SkipEgress: true}})
	}})
	h.reg.Ring().Add(status.Event{Event: "agentd_careless", Fields: map[string]any{"token": fakeTunnel, "reason": "kept"}})
	csrf := h.login()
	if r := h.get("/bundle"); r.code != http.StatusOK || h.bundles.Load() != 0 {
		t.Fatal("GET /bundle built a bundle")
	}
	r := h.post("/bundle", csrf, nil)
	if r.code != http.StatusOK || r.header.Get("Content-Type") != "application/zip" || !strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment; filename=\"verifyx-agentd-support-") {
		t.Fatalf("bundle = %d %v", r.code, r.header)
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(r.body)), int64(len(r.body)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		for _, s := range []string{fakeTunnel, fakeAgentToken, fakeBindPW, fakeBindDN, "FAKE-BIND-DN-CONSOLE"} {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s contains %q", f.Name, s)
			}
		}
	}
	for _, s := range []string{fakeTunnel, fakeAgentToken, fakeBindPW} {
		if strings.Contains(r.body, s) {
			t.Errorf("raw zip contains %q", s)
		}
	}
	if !names["status.json"] || !names["events.jsonl"] || !names["bridge-config.redacted.json"] {
		t.Fatalf("entries = %v", names)
	}
	if r := h.post("/bundle", csrf, nil); r.code != http.StatusSeeOther || r.header.Get("Location") != "/bundle?m=limited" {
		t.Fatalf("second bundle = %d", r.code)
	}
}

func TestServeWritesAndRemovesTokenFile(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx) }()
	creds, err := ReadCredentials(h.stateDir)
	if err != nil || creds.URL != "http://"+h.srv.Addr()+"/" {
		t.Fatalf("creds = %+v %v", creds, err)
	}
	// A real HTTP round trip through the listener.
	res, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Get(creds.URL + "login")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("login over the network = %d", res.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.srv.TokenPath()); !os.IsNotExist(err) {
		t.Fatal("console.token left after stop")
	}
	if _, err := ReadCredentials(h.stateDir); err == nil || !strings.Contains(err.Error(), "not running or not enabled") {
		t.Fatalf("missing token file = %v", err)
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "10.1.2.3:7394"} {
		// Refused before any socket is opened; if that check ever passed,
		// Listen is not called, so the test never binds a non-loopback address.
		if err := loopback.ValidateListen(addr); err == nil {
			t.Errorf("%q passed ValidateListen", addr)
			continue
		}
		if ln, err := Listen(context.Background(), addr); err == nil {
			_ = ln.Close()
			t.Errorf("%q accepted", addr)
		}
	}
	_ = freePort
}

func TestDirectoryPageShowsSignInStateWithoutAPasswordForm(t *testing.T) {
	h := newHarnessLoggedIn(t, options{})
	created := h.clock.now().Add(-72 * time.Hour)
	h.reg.BridgeHPKEKey("kid-test-123", created, "", nil)
	h.reg.BridgeResponseKey("rk-test-456", created, "", nil)
	h.reg.BridgeResponseSigningKey("rk-prev-789")
	h.reg.BridgeAuthentication("ok", 40*time.Millisecond)
	h.reg.BridgeAuthentication("invalid_credentials", 40*time.Millisecond)
	h.reg.BridgeAuthentication("invalid_credentials", 40*time.Millisecond)
	want := map[string][]string{
		"/keys":      {"kid-test-123", "<td>3 days</td>", "bridge key rotate", "rk-test-456", "Response-signing key", "bridge.response_key", "rk-prev-789 (the previous key, until VerifyX confirms this key"},
		"/activity":  {`<p class="tile-value">3</p>`, "<code>invalid_credentials</code></th><td>Wrong password</td><td class=\"num\">2</td>", "Median</th><td>40ms"},
		"/directory": {"directory verify --login", `<option value="userPrincipalName"`},
		"/config":    {"userPrincipalName, sAMAccountName, mail", "max_failures 5, failure_window 15m0s"},
	}
	for path, wants := range want {
		r := h.get(path)
		if r.code != http.StatusOK {
			t.Fatalf("%s: status %d", path, r.code)
		}
		for _, w := range wants {
			if !strings.Contains(r.body, w) {
				t.Errorf("%s misses %q", path, w)
			}
		}
	}
	// No form anywhere to type a user's password into.
	for _, p := range append(getPages, "/login") {
		r := h.get(p)
		if strings.Contains(r.body, "/directory/verify") || (p != "/login" && strings.Contains(r.body, `type="password"`)) {
			t.Fatalf("%s offers a password test form", p)
		}
	}
	if r := h.post("/directory/verify", h.csrf(), url.Values{"login": {"x"}, "password": {"y"}}); r.code != http.StatusNotFound {
		t.Fatalf("POST /directory/verify = %d", r.code)
	}
}

func TestConfigPageShowsVerificationSettings(t *testing.T) {
	h := newHarnessLoggedIn(t, options{})
	r := h.get("/config")
	if r.code != http.StatusOK {
		t.Fatalf("status %d", r.code)
	}
	for _, want := range []string{"Sign-in with directory passwords", "login_attributes", "userPrincipalName, sAMAccountName, mail",
		"(&amp;(objectCategory=person)(objectClass=user))", "max_failures 5, failure_window 15m0s, cooldown 15m0s, max_concurrent 8, rate_per_minute 120",
		"hpke.previous_key_grace</th><td>24h0m0s"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if r := newHarnessLoggedIn(t, options{noDirectory: true}).get("/config"); strings.Contains(r.body, "Sign-in with directory passwords") {
		t.Fatal("verification settings shown without a bridge")
	}
}
