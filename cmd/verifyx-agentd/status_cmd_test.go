package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

type nopDir struct{}

func (nopDir) Ping(context.Context) error { return nil }
func (nopDir) Search(context.Context, ldapconn.SearchRequest) (*ldapconn.SearchResult, error) {
	return &ldapconn.SearchResult{}, nil
}
func (nopDir) Close() error { return nil }

func testBridgeHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"issuer": "https://issuer.example", "connector_id": "conn_abc",
		"ldap": map[string]any{"url": "ldaps://dc1.example", "bind_dn": "CN=svc,DC=example", "bind_password_file": pw, "base_dn": "DC=example"},
	})
	cfg, err := bridge.ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := bridge.New(cfg, bridge.Deps{Directory: nopDir{}})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

// TestBridgeAndStatusMuxesAreSeparate: the bridge never serves the status
// paths, and the status listener never serves the bridge's /v1/* paths.
func TestBridgeAndStatusMuxesAreSeparate(t *testing.T) {
	bridgeHandler := testBridgeHandler(t)
	for _, p := range []string{"/healthz", "/readyz", "/status", "/events"} {
		w := httptest.NewRecorder()
		bridgeHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("bridge GET %s = %d", p, w.Code)
		}
	}

	reg := status.New(status.Config{})
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := statusapi.NewServer(ln, t.TempDir(), reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	creds, err := statusapi.ReadCredentials(filepath.Dir(srv.TokenPath()))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/health"}, {http.MethodGet, "/v1/search"}, {http.MethodPost, "/v1/search"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		r.Host = srv.Addr()
		r.Header.Set("Authorization", "Bearer "+creds.Token)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("status listener %s %s = %d", tc.method, tc.path, w.Code)
		}
		if strings.Contains(w.Body.String(), "bridge_version") {
			t.Errorf("status listener served bridge content for %s", tc.path)
		}
	}
}

func TestStatusCommandExitCodes(t *testing.T) {
	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "state.json")

	// No agent: exit 2 with a clear message.
	err := cmdStatus([]string{"--state", statePath}, io.Discard)
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != statusExitUnreachable || !strings.Contains(exit.msg, "no running agent") {
		t.Fatalf("no agent: %v", err)
	}

	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc", ControlPlane: "https://cp.example"})
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := statusapi.NewServer(ln, stateDir, reg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Down (tunnel not running): exit 1.
	var out bytes.Buffer
	err = cmdStatus([]string{"--state", statePath}, &out)
	if !errors.As(err, &exit) || exit.code != statusExitUnhealthy {
		t.Fatalf("down: %v", err)
	}
	if !strings.Contains(out.String(), "tunnel_not_running") || !strings.HasPrefix(out.String(), "overall") {
		t.Fatalf("text = %s", out.String())
	}

	// OK: exit 0, JSON parity.
	reg.TunnelState(status.TunnelRunning, "", "")
	ready := true
	reg.TunnelReadiness(&ready, 4, "")
	out.Reset()
	if err := cmdStatus([]string{"--state", statePath, "--json"}, &out); err != nil {
		t.Fatalf("ok: %v", err)
	}
	var snap status.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil || snap.Overall.State != status.OverallOK || snap.Tunnel.Connections != 4 {
		t.Fatalf("json = %s (%v)", out.String(), err)
	}

	// A stale token file: exit 2.
	if err := os.WriteFile(filepath.Join(stateDir, statusapi.TokenFileName),
		[]byte(`{"addr":"`+srv.Addr()+`","token":"`+strings.Repeat("0", 64)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdStatus([]string{"--state", statePath}, io.Discard); !errors.As(err, &exit) || exit.code != statusExitUnreachable {
		t.Fatalf("stale token: %v", err)
	}
}

func TestStatusTextShowsEveryDependency(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc", ControlPlane: "https://cp.example", Now: func() time.Time { return now }})
	reg.TunnelState(status.TunnelRunning, "", "127.0.0.1:20241")
	ready := true
	reg.TunnelReadiness(&ready, 4, "")
	reg.SetTransportVersion("2026.6.0")
	reg.HeartbeatResult(0, "connect_failed")
	reg.RouteSync("")
	reg.RouteStateChanged(status.RouteState{Count: 2, CountByKind: map[string]int{"agent": 1, "first_party": 1}})
	reg.EnableBridge(status.BridgeInfo{Listen: "127.0.0.1:7391", LDAPTLSMode: "ldaps", LDAPServerName: "dc1"}, nil)
	reg.BridgeLDAPHealth(false, "bind_failed")
	reg.BridgeDirectoryInfo("active_directory", 4)
	reg.BridgeAuthentication("ok", 30*time.Millisecond)
	reg.HeartbeatRoundTrip(80 * time.Millisecond)
	snap := reg.Snapshot()
	var out bytes.Buffer
	writeStatusText(&out, &snap, now)
	text := out.String()
	for _, want := range []string{
		"overall       degraded    heartbeat_failing, ldap_unreachable",
		"tunnel        ok          running, ready, 4 connection(s), 0 restart(s), transport 2026.6.0",
		"heartbeat     attention   1 consecutive failure(s), last error connect_failed, last success never, health report unknown",
		"routes        ok          2 route(s) (agent 1, first_party 1)",
		"route proxy   off         not configured",
		"bridge        attention   127.0.0.1:7391, ldaps dc1, ldap unreachable 0s ago (bind_failed)",
		"directory     ok          active_directory, 4 naming context(s)",
		"round trip 80ms",
		"last 1: median 30ms, p95 30ms, max 30ms; 0 in progress, 0 user(s) paused, last ok 0s ago",
		"failing hop: " + status.HopServiceAccount,
		"bridge key    attention   none yet",
		"response key  attention   none yet",
		"sign-ins      ok          1 check(s)",
		"lockout       unknown     not read yet",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	deps, steps, found := strings.Cut(text, "\nnext steps:\n")
	if !found {
		t.Fatalf("no next steps:\n%s", text)
	}
	if n := strings.Count(deps, "\n"); n != 12 {
		t.Fatalf("%d dependency lines:\n%s", n, text)
	}
	for _, code := range []string{status.ReasonHeartbeatFailing, status.ReasonLDAPUnreachable} {
		if e := status.ExplainIn(code, snap); !strings.Contains(steps, code+": "+e.Summary) || !strings.Contains(steps, e.Action) {
			t.Errorf("next steps miss %s:\n%s", code, steps)
		}
	}
}

func TestDoctorTextShowsWarnSkipAndHints(t *testing.T) {
	reports := []doctor.Report{
		{Name: "clock_skew", Status: doctor.StatusWarn, OK: true, Detail: "local clock is 45s ahead", Hint: "sync NTP"},
		{Name: "ldap_bind", Status: doctor.StatusSkipped, OK: true, Detail: "bind password not read"},
		{Name: "control_plane_https", Status: doctor.StatusOK, OK: true, Detail: "HTTP 404"},
	}
	var out bytes.Buffer
	if err := writeDoctorReport(&out, reports, false, false); err != nil {
		t.Fatalf("warnings must not fail doctor: %v", err)
	}
	text := out.String()
	for _, want := range []string{"clock_skew               WARN", "hint: sync NTP", "ldap_bind                SKIP", "control_plane_https      ok"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	out.Reset()
	reports = append(reports, doctor.Report{Name: "ldap_tls", Status: doctor.StatusFail, Detail: "x509"})
	if err := writeDoctorReport(&out, reports, true, false); !errors.Is(err, errDoctorFailed) {
		t.Fatalf("fail not reported: %v", err)
	}
	var doc struct {
		OK     bool            `json:"ok"`
		Checks []doctor.Report `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.OK || doc.Checks[0].Status != doctor.StatusWarn || doc.Checks[0].Hint == "" {
		t.Fatalf("json = %s", out.String())
	}
}

func TestStatusTextShowsHealthReportAndSkew(t *testing.T) {
	reg := status.New(status.Config{})
	reg.HeartbeatResult(200, "")
	reg.HealthReportResult("stored")
	reg.ClockSkew(-3 * time.Second)
	snap := reg.Snapshot()
	var out bytes.Buffer
	writeStatusText(&out, &snap, time.Now())
	if !strings.Contains(out.String(), "health report stored, clock skew -3s") {
		t.Fatalf("status text:\n%s", out.String())
	}
}

func TestStatusTextShowsAgentVersionJudgement(t *testing.T) {
	for _, tc := range []struct{ state, minimum, latest, want string }{
		{status.AgentVersionUnsupported, "1.5.0", "1.6.0", "agent version unsupported (minimum 1.5.0): upgrade verifyx-agentd"},
		{status.AgentVersionUpdateAvailable, "", "1.6.0", "update available (1.6.0)"},
	} {
		reg := status.New(status.Config{})
		reg.HeartbeatResult(200, "")
		reg.AgentVersionStatus(tc.state, tc.minimum, tc.latest)
		snap := reg.Snapshot()
		var out bytes.Buffer
		writeStatusText(&out, &snap, time.Now())
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%s: status text:\n%s", tc.state, out.String())
		}
	}
	reg := status.New(status.Config{})
	reg.HeartbeatResult(200, "")
	reg.AgentVersionStatus(status.AgentVersionCurrent, "", "")
	snap := reg.Snapshot()
	var out bytes.Buffer
	writeStatusText(&out, &snap, time.Now())
	if strings.Contains(out.String(), "update available") || strings.Contains(out.String(), "unsupported") {
		t.Fatalf("current version shown as behind:\n%s", out.String())
	}
}

func TestStatusLiveExitCodes(t *testing.T) {
	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "state.json")
	var exit *exitError
	if err := cmdStatus([]string{"--state", statePath, "--live"}, io.Discard); !errors.As(err, &exit) || exit.code != statusExitUnreachable {
		t.Fatalf("not running: %v", err)
	}
	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc", ControlPlane: "https://cp.example"})
	reg.ExpectLoop(status.LoopHeartbeat, time.Hour)
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := statusapi.NewServer(ln, stateDir, reg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	// Degraded and even down (tunnel not running) is still alive.
	var out bytes.Buffer
	if err := cmdStatus([]string{"--state", statePath, "--live"}, &out); err != nil || strings.TrimSpace(out.String()) != "alive" {
		t.Fatalf("alive: %v %q", err, out.String())
	}
	// A stuck loop: exit 1, naming it.
	reg.ExpectLoop(status.LoopSupervisor, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	out.Reset()
	err = cmdStatus([]string{"--state", statePath, "--live"}, &out)
	if !errors.As(err, &exit) || exit.code != statusExitUnhealthy || !strings.Contains(out.String(), "supervisor") {
		t.Fatalf("stuck: %v %q", err, out.String())
	}
}

func TestStatusLockoutLine(t *testing.T) {
	five, six := 5, 600
	l := status.Lockout{Policy: "domain", DirectoryThreshold: &five, DirectoryDurationSeconds: &six,
		ConfiguredMaxFailures: 5, EffectiveMaxFailures: 3, EffectiveCooldownSeconds: 600, Reduced: true}
	if w, d := lockoutWord(l), lockoutDetail(l); w != "ok" ||
		d != "domain policy locks after 5; max_failures 3, cool-down 10m0s (reduced from the configured 5 to stay below the threshold); fine-grained policies apply per user" {
		t.Fatalf("%s %s", w, d)
	}
	l = status.Lockout{Policy: "unreadable", ConfiguredMaxFailures: 5, EffectiveMaxFailures: 5, EffectiveCooldownSeconds: 900}
	if w, d := lockoutWord(l), lockoutDetail(l); w != "attention" || !strings.Contains(d, "could not be read") {
		t.Fatalf("%s %s", w, d)
	}
}

func TestStatusRouteProxyLine(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	reg := status.New(status.Config{Version: "1.0.0", Now: func() time.Time { return now }})
	confirmed := now.Add(-2 * time.Minute)
	list := status.RouteProxyList{Allowing: true, ConfirmedAt: &confirmed}
	reg.EnableRouteProxy(status.RouteProxyInfo{Listen: "127.0.0.1:7395", MaxAge: 10 * time.Minute}, func() status.RouteProxyList { return list })
	text := func() string {
		snap := reg.Snapshot()
		var out bytes.Buffer
		writeStatusText(&out, &snap, now)
		return out.String()
	}
	if got := text(); !strings.Contains(got, "route proxy   not serving 127.0.0.1:7395") || !strings.Contains(got, status.ReasonRouteProxyNotForwarding) {
		t.Fatalf("not serving:\n%s", got)
	}
	reg.RouteProxyServing(true)
	reg.RouteProxyRequest("forwarded", "")
	reg.RouteProxyRequest("refused", "unlisted_host")
	if got := text(); !strings.Contains(got, "route proxy   enforcing   127.0.0.1:7395, list confirmed 2m0s ago; 1 forwarded, 1 refused, 0 upstream failure(s)") {
		t.Fatalf("enforcing:\n%s", got)
	}
	list = status.RouteProxyList{Allowing: false, RefusingReason: "stale", ConfirmedAt: &confirmed}
	if got := text(); !strings.Contains(got, "route proxy   refusing    127.0.0.1:7395, refusing every request (stale)") {
		t.Fatalf("refusing:\n%s", got)
	}
	// status --json carries the section.
	raw, err := json.Marshal(reg.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"route_proxy":{"enabled":true,"listen":"127.0.0.1:7395","max_age_seconds":600,"enforcing":true,"allowing":false,"refusing_reason":"stale"`) {
		t.Fatalf("json: %s", raw)
	}
}
