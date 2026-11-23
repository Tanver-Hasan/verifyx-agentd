package statusapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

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

type running struct {
	srv   *Server
	reg   *status.Registry
	dir   string
	creds Credentials
	logs  *syncBuffer
	stop  func()
}

func start(t *testing.T) *running {
	t.Helper()
	reg := status.New(status.Config{Version: "1.2.3", ConnectorID: "conn_abc", ControlPlane: "https://cp.example"})
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	logs := &syncBuffer{}
	srv, err := NewServer(ln, dir, reg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	creds, err := ReadCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("serve: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return &running{srv: srv, reg: reg, dir: dir, creds: creds, logs: logs, stop: stop}
}

func (r *running) request(t *testing.T, method, path, host, token string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+r.srv.Addr()+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(body)
}

func makeReady(reg *status.Registry) {
	reg.TunnelState(status.TunnelRunning, "", "")
	ready := true
	reg.TunnelReadiness(&ready, 2, "")
}

func TestHealthzAndReadyzNeedNoAuthAndCarryNoDetail(t *testing.T) {
	r := start(t)
	code, hdr, body := r.request(t, http.MethodGet, PathHealthz, "", "")
	if code != 200 || body != "ok\n" || hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("healthz = %d %q %v", code, body, hdr)
	}
	code, _, body = r.request(t, http.MethodGet, PathReadyz, "", "")
	if code != http.StatusServiceUnavailable || body != `{"state":"down","reasons":["tunnel_not_running"]}`+"\n" {
		t.Fatalf("readyz before ready = %d %s", code, body)
	}
	makeReady(r.reg)
	code, _, body = r.request(t, http.MethodGet, PathReadyz, "", "")
	if code != 200 || body != `{"state":"ok","reasons":[]}`+"\n" {
		t.Fatalf("readyz = %d %s", code, body)
	}
	r.reg.HeartbeatResult(0, "timeout")
	if code, _, _ = r.request(t, http.MethodGet, PathReadyz, "", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("degraded readyz = %d", code)
	}
}

func TestStatusAndEventsRequireTheToken(t *testing.T) {
	r := start(t)
	for _, path := range []string{PathStatus, PathEvents, PathTransportDebug} {
		for _, tok := range []string{"", "wrong", strings.Repeat("0", 64), r.creds.Token + "x"} {
			code, hdr, body := r.request(t, http.MethodGet, path, "", tok)
			if code != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") != "Bearer" || strings.Contains(body, "conn_abc") {
				t.Fatalf("%s with token %q: %d %s", path, tok, code, body)
			}
		}
		code, _, body := r.request(t, http.MethodGet, path, "", r.creds.Token)
		if code != 200 {
			t.Fatalf("%s with the token: %d %s", path, code, body)
		}
	}
	if strings.Contains(r.logs.String(), r.creds.Token) {
		t.Fatal("token logged")
	}
	if !strings.Contains(r.logs.String(), "agentd_status_auth_denied") {
		t.Fatal("denial not logged")
	}
}

func TestHostHeaderMustNameTheListener(t *testing.T) {
	r := start(t)
	_, port, _ := net.SplitHostPort(r.srv.Addr())
	for _, host := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port} {
		if code, _, _ := r.request(t, http.MethodGet, PathHealthz, host, ""); code != 200 {
			t.Errorf("host %q refused: %d", host, code)
		}
	}
	for _, host := range []string{"evil.example", "evil.example:" + port, "127.0.0.1:1", "127.0.0.1", "LOCALHOST:" + port, "localhost.:" + port, "127.0.0.2:" + port} {
		code, _, body := r.request(t, http.MethodGet, PathStatus, host, r.creds.Token)
		if code != http.StatusForbidden || strings.Contains(body, "conn_abc") {
			t.Errorf("host %q: %d %s", host, code, body)
		}
	}
}

func TestOnlyGETAndOnlyKnownPaths(t *testing.T) {
	r := start(t)
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions, http.MethodPatch} {
		code, hdr, _ := r.request(t, m, PathStatus, "", r.creds.Token)
		if code != http.StatusMethodNotAllowed || hdr.Get("Allow") != "GET" {
			t.Errorf("%s: %d", m, code)
		}
		if hdr.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header present", m)
		}
	}
	for _, p := range []string{"/", "/v1/health", "/v1/search", "/v1/verify-credentials", "/status/", "/debug/pprof/", "/metrics"} {
		if code, _, _ := r.request(t, http.MethodGet, p, "", r.creds.Token); code != http.StatusNotFound {
			t.Errorf("GET %s = %d", p, code)
		}
	}
}

func TestClientRoundTrip(t *testing.T) {
	r := start(t)
	makeReady(r.reg)
	r.reg.Ring().Add(status.Event{Event: "agentd_test", Level: "info"})
	c := NewClient(r.creds)
	s, err := c.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Agent.ConnectorID != "conn_abc" || s.Overall.State != status.OverallOK || s.Tunnel.Connections != 2 {
		t.Fatalf("snapshot = %+v", s)
	}
	events, err := c.Events(context.Background())
	if err != nil || len(events) != 1 || events[0].Event != "agentd_test" {
		t.Fatalf("events = %+v %v", events, err)
	}

	stale := NewClient(Credentials{Addr: r.creds.Addr, Token: strings.Repeat("a", 64)})
	var se *StatusError
	if _, err := stale.Snapshot(context.Background()); !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
		t.Fatalf("stale token: %v", err)
	}
}

func TestCredentialsFileLifecycle(t *testing.T) {
	r := start(t)
	path := filepath.Join(r.dir, TokenFileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
	if len(r.creds.Token) != 64 || r.creds.Addr != r.srv.Addr() {
		t.Fatalf("creds = %+v", r.creds)
	}
	r.stop()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("token file left after stop: %v", err)
	}
	if _, err := ReadCredentials(r.dir); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("missing file = %v", err)
	}
	// The stopped listener is unreachable.
	if _, err := NewClient(r.creds).Snapshot(context.Background()); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("stopped agent = %v", err)
	}
	// A new start gets a new token.
	r2 := start(t)
	if r2.creds.Token == r.creds.Token {
		t.Fatal("token reused across starts")
	}
}

// relabeled is a loopback listener that reports another address, so the
// non-loopback refusal is tested without ever binding a wildcard or LAN
// address (which would also make Windows Firewall prompt).
type relabeled struct {
	net.Listener
	addr net.Addr
}

func (r *relabeled) Addr() net.Addr { return r.addr }

func TestListenRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0", "0.0.0.0:7393", "[::]:7393", "10.1.2.3:7393"} {
		// Refused before any socket is opened; if that check ever passed,
		// Listen is not called, so the test never binds.
		if err := loopback.ValidateListen(addr); err == nil {
			t.Errorf("%q passed ValidateListen", addr)
			continue
		}
		if ln, err := Listen(context.Background(), addr); err == nil {
			_ = ln.Close()
			t.Errorf("%q accepted", addr)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, ip := range []net.IP{net.IPv4zero, net.IPv6unspecified, net.ParseIP("10.1.2.3")} {
		fake := &relabeled{Listener: ln, addr: &net.TCPAddr{IP: ip, Port: 7393}}
		if _, err := NewServer(fake, t.TempDir(), status.New(status.Config{}), nil); err == nil {
			t.Fatalf("NewServer accepted a listener on %s", ip)
		}
	}
}

func TestReadCredentialsRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	for _, content := range []string{"{}", `{"addr":"10.0.0.1:7393","token":"x"}`, `{"addr":"127.0.0.1:7393"}`, "not json"} {
		if err := os.WriteFile(filepath.Join(dir, TokenFileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadCredentials(dir); err == nil {
			t.Errorf("%q accepted", content)
		}
	}
}

func TestHealthzReflectsLoopLivenessWithoutDetail(t *testing.T) {
	r := start(t)
	r.reg.ExpectLoop(status.LoopHeartbeat, time.Hour)
	if code, _, body := r.request(t, http.MethodGet, PathHealthz, "", ""); code != http.StatusOK || body != "ok\n" {
		t.Fatalf("alive: %d %q", code, body)
	}
	c := NewClient(r.creds)
	if code, err := c.Live(context.Background()); err != nil || code != http.StatusOK {
		t.Fatalf("Live: %d %v", code, err)
	}
	// A loop that stops ticking makes the process "not alive"; the body
	// says only that.
	r.reg.ExpectLoop(status.LoopRouteSync, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	code, _, body := r.request(t, http.MethodGet, PathHealthz, "", "")
	if code != http.StatusServiceUnavailable || body != "unavailable\n" {
		t.Fatalf("stuck: %d %q", code, body)
	}
	if code, err := c.Live(context.Background()); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("Live stuck: %d %v", code, err)
	}
	r.reg.ExpectLoop(status.LoopRouteSync, time.Hour)
	if code, _, _ := r.request(t, http.MethodGet, PathHealthz, "", ""); code != http.StatusOK {
		t.Fatalf("revived: %d", code)
	}
}

func TestPreviousAgent(t *testing.T) {
	if got := PreviousAgent(context.Background(), t.TempDir()); got != PreviousNone {
		t.Fatalf("empty dir: %s", got)
	}
	r := start(t)
	if got := PreviousAgent(context.Background(), r.dir); got != PreviousRunning {
		t.Fatalf("running agent: %s", got)
	}
	// A killed agent leaves status.token behind with nothing listening.
	creds, _ := os.ReadFile(filepath.Join(r.dir, TokenFileName))
	r.stop()
	if err := os.WriteFile(filepath.Join(r.dir, TokenFileName), creds, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := PreviousAgent(context.Background(), r.dir); got != PreviousUnclean {
		t.Fatalf("killed agent: %s", got)
	}
}

func TestTransportDebugLinesRoundTrip(t *testing.T) {
	r := start(t)
	c := NewClient(r.creds)
	lines, err := c.TransportDebugLines(context.Background())
	if err != nil || len(lines) != 0 {
		t.Fatalf("empty ring: %v %v", lines, err)
	}
	r.reg.AddTransportDebugLine("raw line 1")
	r.reg.AddTransportDebugLine("raw line 2")
	lines, err = c.TransportDebugLines(context.Background())
	if err != nil || len(lines) != 2 || lines[1] != "raw line 2" {
		t.Fatalf("lines %v %v", lines, err)
	}
	// Neither the snapshot nor the events carry them.
	snap, err := c.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(snap); strings.Contains(string(raw), "raw line") {
		t.Fatal("raw transport lines leaked into the snapshot")
	}
}
