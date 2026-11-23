package console

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// Recognisable fake secrets that must never appear in a console response.
const (
	fakeBindPW     = "FAKE-BIND-PW-CONSOLE-61c"
	fakeBindDN     = "CN=FAKE-BIND-DN-CONSOLE,OU=Svc,DC=corp,DC=example"
	fakeTunnel     = "FAKE-TUNNEL-TOKEN-CONSOLE-2d"
	fakeAgentToken = "FAKE-AGENT-TOKEN-CONSOLE-9e"
	fakeJWT        = "eyJhbGciOiJFUzI1NiJ9.FAKE-JWT-BODY.FAKE-SIG"
	fakeFilter     = "(sAMAccountName=FAKE-BRIDGE-FILTER)"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// recordingDir is the LDAP directory behind a real bridge.Server.
type recordingDir struct {
	mu     sync.Mutex
	calls  []ldapconn.SearchRequest
	result *ldapconn.SearchResult
}

func (d *recordingDir) Ping(context.Context) error { return nil }
func (d *recordingDir) Close() error               { return nil }
func (d *recordingDir) Search(_ context.Context, req ldapconn.SearchRequest) (*ldapconn.SearchResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, req)
	if d.result == nil {
		return &ldapconn.SearchResult{}, nil
	}
	return d.result, nil
}

func (d *recordingDir) last() ldapconn.SearchRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls[len(d.calls)-1]
}

type harness struct {
	t        *testing.T
	srv      *Server
	reg      *status.Registry
	clock    *clock
	dir      *recordingDir
	stateDir string
	logs     *syncBuffer
	routes   []allowlist.Route
	syncs    atomic.Int32
	checks   atomic.Int32
	bundles  atomic.Int32
	block    chan struct{} // when set, RunChecks waits on it
	report   atomic.Pointer[SentReport]
	jarMu    sync.Mutex
	cookies  map[string]*http.Cookie
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testBridge(t *testing.T, dir ldapconn.Directory) *bridge.Server {
	t.Helper()
	d := t.TempDir()
	pw := filepath.Join(d, "pw")
	if err := os.WriteFile(pw, []byte(fakeBindPW), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"issuer": "https://issuer.example", "connector_id": "conn_test", "max_page_size": 200,
		"timeouts": map[string]string{"dial": "1s", "tls_handshake": "1s", "operation": "1s"},
		"ldap":     map[string]any{"url": "ldaps://127.0.0.1:1", "bind_dn": fakeBindDN, "bind_password_file": pw, "base_dn": "DC=corp,DC=example"},
	})
	cfg, err := bridge.ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := bridge.New(cfg, bridge.Deps{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

type options struct {
	noDirectory bool
	writeBundle func(context.Context, io.Writer) error
	executable  string
}

func newHarness(t *testing.T, opts ...options) *harness {
	t.Helper()
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	c := &clock{t: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)}
	logs := &syncBuffer{}
	reg := status.New(status.Config{Version: "1.2.3", ConnectorID: "conn_test", ControlPlane: "https://cp.example", Now: c.now})
	logger := slog.New(reg.LogHandler(slog.NewJSONHandler(logs, nil)))
	h := &harness{t: t, reg: reg, clock: c, logs: logs, stateDir: t.TempDir(), dir: &recordingDir{}, cookies: map[string]*http.Cookie{}}
	h.routes = []allowlist.Route{{RouteName: "crm", Upstream: "http://10.0.0.5:8080", Kind: "agent"}}
	deps := Deps{
		Status: reg,
		Routes: func() []allowlist.Route { return append([]allowlist.Route(nil), h.routes...) },
		SyncRoutes: func(context.Context) error {
			h.syncs.Add(1)
			return nil
		},
		RunChecks: func(ctx context.Context) []doctor.Report {
			h.checks.Add(1)
			if h.block != nil {
				select {
				case <-h.block:
				case <-ctx.Done():
				}
			}
			return []doctor.Report{{Name: "control_plane_https", OK: true, Status: doctor.StatusOK, Detail: "HTTP 404"},
				{Name: "clock_skew", OK: true, Status: doctor.StatusWarn, Detail: "45s ahead", Hint: "sync NTP"}}
		},
		WriteBundle: func(_ context.Context, w io.Writer) error {
			h.bundles.Add(1)
			_, err := w.Write([]byte("PK-fake-zip"))
			return err
		},
		LastReport: func() *SentReport { return h.report.Load() },
		Settings: Settings{Version: "1.2.3", StatePath: filepath.Join(h.stateDir, "state.json"), StatusListen: "127.0.0.1:7393", TunnelMetrics: "auto", Transport: "verifyx-transport",
			ControlPlaneURL: "https://cp.example"},
		Logger: logger,
		Now:    c.now,
	}
	if o.writeBundle != nil {
		deps.WriteBundle = o.writeBundle
	}
	deps.Settings.Executable = o.executable
	if !o.noDirectory {
		deps.Directory = testBridge(t, h.dir)
		deps.Settings.BridgeConfigPath = "/etc/verifyx/bridge.json"
	}
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv, err := New(ln, h.stateDir, deps)
	if err != nil {
		t.Fatal(err)
	}
	h.srv = srv
	return h
}

type resp struct {
	code   int
	header http.Header
	body   string
}

type req struct {
	method  string
	path    string
	form    url.Values
	host    string // default: the listener address
	headers map[string]string
	noJar   bool
}

func (h *harness) do(r req) resp {
	h.t.Helper()
	var body io.Reader
	if r.form != nil {
		body = strings.NewReader(r.form.Encode())
	}
	hr := httptest.NewRequest(r.method, r.path, body)
	hr.Host = h.srv.Addr()
	if r.host != "" {
		hr.Host = r.host
	}
	if r.form != nil {
		hr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range r.headers {
		hr.Header.Set(k, v)
	}
	if !r.noJar {
		h.jarMu.Lock()
		for _, c := range h.cookies {
			hr.AddCookie(c)
		}
		h.jarMu.Unlock()
	}
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, hr)
	res := w.Result()
	if !r.noJar {
		h.jarMu.Lock()
		defer h.jarMu.Unlock()
		for _, c := range res.Cookies() {
			if c.MaxAge < 0 {
				delete(h.cookies, c.Name)
			} else {
				h.cookies[c.Name] = c
			}
		}
	}
	b, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, header: res.Header, body: string(b)}
}

func (h *harness) get(path string) resp { return h.do(req{method: http.MethodGet, path: path}) }

var (
	loginTokenRe = regexp.MustCompile(`name="login_token" value="([0-9a-f]{64})"`)
	csrfRe       = regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`)
)

func (h *harness) code() string {
	h.t.Helper()
	c, err := ReadCredentials(h.stateDir)
	if err != nil {
		h.t.Fatal(err)
	}
	return c.Code
}

// loginWith submits code through the sign-in form.
func (h *harness) loginWith(code string) resp {
	h.t.Helper()
	page := h.get("/login")
	m := loginTokenRe.FindStringSubmatch(page.body)
	if m == nil {
		h.t.Fatalf("no login token in %s", page.body)
	}
	return h.do(req{method: http.MethodPost, path: "/login", form: url.Values{"code": {code}, "login_token": {m[1]}}})
}

// login signs in and returns the session's CSRF token.
func (h *harness) login() string {
	h.t.Helper()
	r := h.loginWith(h.code())
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/" {
		h.t.Fatalf("login = %d %s", r.code, r.body)
	}
	return h.csrf()
}

func (h *harness) csrf() string {
	h.t.Helper()
	page := h.get("/")
	m := csrfRe.FindStringSubmatch(page.body)
	if m == nil {
		h.t.Fatalf("no csrf token (%d) in %s", page.code, page.body)
	}
	return m[1]
}

func (h *harness) post(path, csrf string, form url.Values) resp {
	h.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if csrf != "" {
		form.Set("csrf", csrf)
	}
	return h.do(req{method: http.MethodPost, path: path, form: form})
}

// wellFormed parses page as HTML with balanced elements.
func wellFormed(t *testing.T, name, page string) {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(page))
	d.Strict = false // HTML boolean attributes; AutoClose handles void elements
	d.AutoClose = xml.HTMLAutoClose
	d.Entity = xml.HTMLEntity
	var stack []string
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s is not well-formed: %v", name, err)
		}
		switch e := tok.(type) {
		case xml.StartElement:
			stack = append(stack, e.Name.Local)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != e.Name.Local {
				t.Fatalf("%s: unbalanced </%s> (open: %v)", name, e.Name.Local, stack)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) != 0 {
		t.Fatalf("%s: unclosed elements %v", name, stack)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}
