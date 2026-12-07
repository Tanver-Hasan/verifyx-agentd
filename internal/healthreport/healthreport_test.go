package healthreport

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// validateBody is an independent re-implementation of the control plane's
// heartbeat contract. It returns every violation it finds.
func validateBody(raw []byte) []string {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return []string{"not a JSON object: " + err.Error()}
	}
	printable := func(v any, max int) bool {
		s, ok := v.(string)
		if !ok || len(s) > max {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] > 0x7e {
				return false
			}
		}
		return true
	}
	integer := func(v any, lo, hi float64) bool {
		f, ok := v.(float64)
		return ok && f == math.Trunc(f) && f >= lo && f <= hi
	}
	keys := func(path string, m map[string]any, allowed ...string) {
		for k := range m {
			if !slices.Contains(allowed, k) {
				bad("%s: key %q is not in the contract", path, k)
			}
		}
	}
	keys("body", doc, "version", "health")
	if v, ok := doc["version"]; ok && !printable(v, 64) {
		bad("version %v", v)
	}
	hv, ok := doc["health"]
	if !ok {
		return errs
	}
	h, ok := hv.(map[string]any)
	if !ok {
		return append(errs, "health is not an object")
	}
	keys("health", h, "overall", "reasons", "uptime_seconds", "os", "arch", "tunnel", "routes", "bridge", "clock_skew_seconds")
	if v, ok := h["overall"]; ok && v != "ok" && v != "degraded" && v != "down" {
		bad("overall %v", v)
	}
	if v, ok := h["reasons"]; ok {
		list, ok := v.([]any)
		if !ok || len(list) > 16 {
			bad("reasons %v", v)
		}
		re := regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
		for _, r := range list {
			if s, ok := r.(string); !ok || !re.MatchString(s) {
				bad("reason %v", r)
			}
		}
	}
	if v, ok := h["uptime_seconds"]; ok && !integer(v, 0, 315360000) {
		bad("uptime_seconds %v", v)
	}
	for _, k := range []string{"os", "arch"} {
		if v, ok := h[k]; ok && !printable(v, 32) {
			bad("%s %v", k, v)
		}
	}
	if v, ok := h["clock_skew_seconds"]; ok && !integer(v, -86400, 86400) {
		bad("clock_skew_seconds %v", v)
	}
	if v, ok := h["tunnel"]; ok {
		t, ok := v.(map[string]any)
		if !ok {
			bad("tunnel")
		}
		keys("tunnel", t, "ready", "connections", "cloudflared_version")
		if r, ok := t["ready"]; ok {
			if _, isBool := r.(bool); !isBool {
				bad("tunnel.ready %v", r)
			}
		}
		if c, ok := t["connections"]; ok && !integer(c, 0, 64) {
			bad("tunnel.connections %v", c)
		}
		if c, ok := t["cloudflared_version"]; ok && !printable(c, 32) {
			bad("tunnel.cloudflared_version %v", c)
		}
	}
	if v, ok := h["routes"]; ok {
		r, ok := v.(map[string]any)
		if !ok {
			bad("routes")
		}
		keys("routes", r, "count", "agent", "first_party", "fail_closed")
		for _, k := range []string{"count", "agent", "first_party"} {
			if c, ok := r[k]; ok && !integer(c, 0, 1024) {
				bad("routes.%s %v", k, c)
			}
		}
		if f, ok := r["fail_closed"]; ok {
			if _, isBool := f.(bool); !isBool {
				bad("routes.fail_closed %v", f)
			}
		}
	}
	if v, ok := h["bridge"]; ok {
		b, ok := v.(map[string]any)
		if !ok {
			bad("bridge")
		}
		keys("bridge", b, "enabled", "ldap_reachable", "tls_mode", "open_cursors", "denied_requests")
		if e, ok := b["enabled"]; ok {
			if _, isBool := e.(bool); !isBool {
				bad("bridge.enabled %v", e)
			}
		}
		if r, ok := b["ldap_reachable"]; ok && r != nil {
			if _, isBool := r.(bool); !isBool {
				bad("bridge.ldap_reachable %v", r)
			}
		}
		if m, ok := b["tls_mode"]; ok && m != nil && m != "ldaps" && m != "starttls" {
			bad("bridge.tls_mode %v", m)
		}
		if c, ok := b["open_cursors"]; ok && !integer(c, 0, 100000) {
			bad("bridge.open_cursors %v", c)
		}
		if c, ok := b["denied_requests"]; ok && !integer(c, 0, 1000000000) {
			bad("bridge.denied_requests %v", c)
		}
	}
	return errs
}

func body(t *testing.T, s status.Snapshot) ([]byte, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(heartbeat.Payload{Version: "1.4.0", Health: Build(s)})
	if err != nil {
		t.Fatal(err)
	}
	if errs := validateBody(raw); len(errs) > 0 {
		t.Fatalf("contract violations %v in %s", errs, raw)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	h, _ := doc["health"].(map[string]any)
	return raw, h
}

func ptr[T any](v T) *T { return &v }

func readySnapshot() status.Snapshot {
	return status.Snapshot{
		Agent:        status.Agent{OS: "linux", Arch: "amd64", UptimeSeconds: 3600, ConnectorID: "conn_secret_id", ControlPlaneHost: "api.example", StatePath: "/state/state.json"},
		ControlPlane: status.ControlPlane{LastErrorKind: "dns", ConsecutiveFailures: 0},
		Tunnel:       status.Tunnel{State: status.TunnelRunning, Ready: ptr(true), Connections: 4, TransportVersion: "2025.11.1", MetricsAddress: "127.0.0.1:20241", LastExitReason: "exit_code_1"},
		Routes:       status.Routes{Count: 2, CountByKind: map[string]int{"agent": 1, "first_party": 1}},
		Bridge:       status.Bridge{Enabled: true, Listen: "127.0.0.1:7391", LDAPServerName: "dc1.corp.example", LDAPTLSMode: "ldaps", LDAPReachable: ptr(true), OpenCursors: 1, Requests: status.Requests{Denied: 5, DeniedByReason: map[string]uint64{"bad_aud": 5}}},
	}
}

func TestBuildHappyPath(t *testing.T) {
	raw, h := body(t, readySnapshot())
	want := `{"version":"1.4.0","health":{"overall":"ok","uptime_seconds":3600,"os":"linux","arch":"amd64",` +
		`"tunnel":{"ready":true,"connections":4,"cloudflared_version":"2025.11.1"},` +
		`"routes":{"count":2,"agent":1,"first_party":1,"fail_closed":false},` +
		`"bridge":{"enabled":true,"ldap_reachable":true,"tls_mode":"ldaps","open_cursors":1,"denied_requests":5}}}`
	if string(raw) != want {
		t.Fatalf("body\n got %s\nwant %s", raw, want)
	}
	if _, ok := h["clock_skew_seconds"]; ok {
		t.Fatal("skew sent before a measurement exists")
	}
	for _, leak := range []string{"conn_secret_id", "api.example", "/state", "127.0.0.1", "dc1.corp.example", "bad_aud", "dns", "exit_code_1"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("body contains %q", leak)
		}
	}
}

func TestBuildCases(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(s *status.Snapshot)
		check func(t *testing.T, h map[string]any)
	}{
		{"readiness unknown omits ready", func(s *status.Snapshot) { s.Tunnel.Ready = nil }, func(t *testing.T, h map[string]any) {
			tun := h["tunnel"].(map[string]any)
			if _, ok := tun["ready"]; ok {
				t.Fatal("ready sent while unknown")
			}
			if h["overall"] != "degraded" || !slices.Equal(toStrings(h["reasons"]), []string{"tunnel_readiness_unknown"}) {
				t.Fatalf("overall %v %v", h["overall"], h["reasons"])
			}
		}},
		{"bridge off sends only enabled false", func(s *status.Snapshot) { s.Bridge = status.Bridge{} }, func(t *testing.T, h map[string]any) {
			b := h["bridge"].(map[string]any)
			if len(b) != 1 || b["enabled"] != false {
				t.Fatalf("bridge = %v", b)
			}
		}},
		{"bridge unchecked sends null reachability and null mode", func(s *status.Snapshot) {
			s.Bridge.LDAPReachable = nil
			s.Bridge.LDAPTLSMode = "plaintext"
		}, func(t *testing.T, h map[string]any) {
			b := h["bridge"].(map[string]any)
			if v, ok := b["ldap_reachable"]; !ok || v != nil {
				t.Fatalf("ldap_reachable = %v (present %v)", v, ok)
			}
			if v, ok := b["tls_mode"]; !ok || v != nil {
				t.Fatalf("tls_mode = %v", v)
			}
		}},
		{"heartbeat_failing alone becomes ok", func(s *status.Snapshot) { s.ControlPlane.ConsecutiveFailures = 5 }, func(t *testing.T, h map[string]any) {
			if h["overall"] != "ok" {
				t.Fatalf("overall = %v", h["overall"])
			}
			if _, ok := h["reasons"]; ok {
				t.Fatalf("reasons = %v", h["reasons"])
			}
		}},
		{"heartbeat_failing dropped but other reasons kept", func(s *status.Snapshot) {
			s.ControlPlane.ConsecutiveFailures = 5
			s.Routes.FailClosed = true
		}, func(t *testing.T, h map[string]any) {
			if h["overall"] != "degraded" || !slices.Equal(toStrings(h["reasons"]), []string{"routes_fail_closed"}) {
				t.Fatalf("%v %v", h["overall"], h["reasons"])
			}
		}},
		{"down stays down", func(s *status.Snapshot) {
			s.Tunnel.Ready = ptr(false)
			s.ControlPlane.ConsecutiveFailures = 5
		}, func(t *testing.T, h map[string]any) {
			if h["overall"] != "down" || !slices.Equal(toStrings(h["reasons"]), []string{"tunnel_not_ready"}) {
				t.Fatalf("%v %v", h["overall"], h["reasons"])
			}
		}},
		{"integers clamp high", func(s *status.Snapshot) {
			s.Agent.UptimeSeconds = math.MaxInt64
			s.Tunnel.Connections = 1000
			s.Routes.Count = 5000
			s.Routes.CountByKind = map[string]int{"agent": 4000, "first_party": 2000}
			s.Bridge.OpenCursors = 1 << 30
			s.Bridge.Requests.Denied = math.MaxUint64
			s.ControlPlane.ClockSkewSeconds = ptr(int64(1 << 40))
		}, func(t *testing.T, h map[string]any) {
			if h["uptime_seconds"] != float64(315360000) || h["tunnel"].(map[string]any)["connections"] != float64(64) ||
				h["routes"].(map[string]any)["count"] != float64(1024) || h["routes"].(map[string]any)["agent"] != float64(1024) ||
				h["bridge"].(map[string]any)["open_cursors"] != float64(100000) || h["bridge"].(map[string]any)["denied_requests"] != float64(1000000000) ||
				h["clock_skew_seconds"] != float64(86400) {
				t.Fatalf("not clamped: %v", h)
			}
		}},
		{"integers clamp low", func(s *status.Snapshot) {
			s.Agent.UptimeSeconds = -5
			s.Tunnel.Connections = -1
			s.Routes.Count = -3
			s.Bridge.OpenCursors = -9
			s.ControlPlane.ClockSkewSeconds = ptr(int64(-1 << 40))
		}, func(t *testing.T, h map[string]any) {
			if h["uptime_seconds"] != float64(0) || h["tunnel"].(map[string]any)["connections"] != float64(0) ||
				h["routes"].(map[string]any)["count"] != float64(0) || h["bridge"].(map[string]any)["open_cursors"] != float64(0) ||
				h["clock_skew_seconds"] != float64(-86400) {
				t.Fatalf("not clamped: %v", h)
			}
		}},
		{"measured skew is sent", func(s *status.Snapshot) { s.ControlPlane.ClockSkewSeconds = ptr(int64(-3)) }, func(t *testing.T, h map[string]any) {
			if h["clock_skew_seconds"] != float64(-3) {
				t.Fatalf("skew %v", h["clock_skew_seconds"])
			}
		}},
		{"strings sanitised and truncated", func(s *status.Snapshot) {
			s.Agent.OS = "lin\x00ux\n" + strings.Repeat("x", 100)
			s.Agent.Arch = "ärm64"
			s.Tunnel.TransportVersion = "2025.11.1 ‮\x7f" + strings.Repeat("9", 50)
		}, func(t *testing.T, h map[string]any) {
			if os := h["os"].(string); len(os) != 32 || !strings.HasPrefix(os, "lin?ux?") {
				t.Fatalf("os %q", os)
			}
			if h["arch"] != "?rm64" {
				t.Fatalf("arch %q", h["arch"])
			}
			if v := h["tunnel"].(map[string]any)["cloudflared_version"].(string); len(v) != 32 || !strings.HasPrefix(v, "2025.11.1 ??") {
				t.Fatalf("version %q", v)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := readySnapshot()
			tc.edit(&s)
			_, h := body(t, s)
			tc.check(t, h)
		})
	}
}

func TestReasonsCappedAndFiltered(t *testing.T) {
	// Every reason at once: heartbeat_failing is dropped, the rest kept in
	// Evaluate's order, and the pattern rejects malformed codes.
	s := readySnapshot()
	s.Tunnel.Ready = ptr(false)
	s.Routes.FailClosed = true
	s.Bridge.LDAPReachable = ptr(false)
	s.Bridge.JWKS.LastFetchOK = ptr(false)
	s.ControlPlane.ClockSkewSeconds = ptr(int64(500))
	s.ControlPlane.ConsecutiveFailures = 9
	_, h := body(t, s)
	got := toStrings(h["reasons"])
	want := []string{"tunnel_not_ready", "clock_skew", "routes_fail_closed", "ldap_unreachable", "jwks_unavailable"}
	if !slices.Equal(got, want) || h["overall"] != "down" {
		t.Fatalf("reasons %v overall %v", got, h["overall"])
	}
	if !reasonPattern.MatchString("clock_skew") || reasonPattern.MatchString("Bad-Code") || reasonPattern.MatchString(strings.Repeat("a", 65)) {
		t.Fatal("reason pattern")
	}
}

// TestRandomSnapshotsAlwaysMeetTheContract is a fuzz-style property test:
// any snapshot, however absurd, maps to a body that passes the contract and
// carries only contract keys.
func TestRandomSnapshotsAlwaysMeetTheContract(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	str := func() string {
		n := rng.IntN(80)
		b := make([]rune, n)
		for i := range b {
			switch rng.IntN(4) {
			case 0:
				b[i] = rune(rng.IntN(0x20))
			case 1:
				b[i] = rune(0x20 + rng.IntN(0x5f))
			case 2:
				b[i] = rune(0x80 + rng.IntN(0x2000))
			default:
				b[i] = rune(rng.IntN(0x10ffff))
			}
		}
		return string(b)
	}
	anyInt := func() int64 {
		switch rng.IntN(4) {
		case 0:
			return rng.Int64() - math.MaxInt64/2
		case 1:
			return -rng.Int64()
		case 2:
			return rng.Int64N(2000) - 1000
		default:
			return math.MaxInt64
		}
	}
	optBool := func() *bool {
		if rng.IntN(3) == 0 {
			return nil
		}
		return ptr(rng.IntN(2) == 0)
	}
	states := []string{status.TunnelStarting, status.TunnelRunning, status.TunnelBackingOff, status.TunnelStopped, "", "weird"}
	for i := range 3000 {
		s := status.Snapshot{
			Agent:        status.Agent{OS: str(), Arch: str(), UptimeSeconds: anyInt(), ConnectorID: str(), StatePath: str()},
			ControlPlane: status.ControlPlane{ConsecutiveFailures: int(anyInt() % 100), LastErrorKind: str()},
			Tunnel:       status.Tunnel{State: states[rng.IntN(len(states))], Ready: optBool(), Connections: int(anyInt()), TransportVersion: str()},
			Routes:       status.Routes{Count: int(anyInt()), CountByKind: map[string]int{"agent": int(anyInt()), "first_party": int(anyInt())}, FailClosed: rng.IntN(2) == 0},
			Bridge: status.Bridge{Enabled: rng.IntN(2) == 0, LDAPReachable: optBool(), LDAPTLSMode: str(), OpenCursors: int(anyInt()),
				Requests: status.Requests{Denied: rng.Uint64()}, JWKS: status.JWKS{LastFetchOK: optBool()}},
		}
		if rng.IntN(2) == 0 {
			v := anyInt()
			s.ControlPlane.ClockSkewSeconds = &v
		}
		if rng.IntN(2) == 0 {
			s.ControlPlane.LastSuccessAt = ptr(time.Unix(0, 0))
		}
		raw, err := json.Marshal(heartbeat.Payload{Version: heartbeat.SanitizeVersion(str()), Health: Build(s)})
		if err != nil {
			t.Fatal(err)
		}
		if errs := validateBody(raw); len(errs) > 0 {
			t.Fatalf("iteration %d: %v\n%s", i, errs, raw)
		}
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestOverallFilterAndCap(t *testing.T) {
	var many []string
	for i := range 20 {
		many = append(many, fmt.Sprintf("reason_%02d", i))
	}
	in := append([]string{"heartbeat_failing", "Bad-Code", "", strings.Repeat("a", 65)}, many...)
	state, reasons := overall(status.Overall{State: status.OverallDegraded, Reasons: in})
	if state != "degraded" || len(reasons) != MaxReasons || reasons[0] != "reason_00" || reasons[15] != "reason_15" {
		t.Fatalf("%s %v", state, reasons)
	}
	if state, reasons := overall(status.Overall{State: status.OverallDegraded, Reasons: []string{"heartbeat_failing"}}); state != "ok" || reasons != nil {
		t.Fatalf("%s %v", state, reasons)
	}
	if state, _ := overall(status.Overall{State: status.OverallDown, Reasons: []string{"tunnel_stopped", "heartbeat_failing"}}); state != "down" {
		t.Fatal(state)
	}
	if state, reasons := overall(status.Overall{State: "weird", Reasons: []string{"x_y"}}); state != "degraded" || len(reasons) != 1 {
		t.Fatalf("unknown state with a reason = %s", state)
	}
}

// The route proxy is not in the control plane's schema yet: neither its state
// nor its reason code may be sent.
func TestRouteProxyNotSent(t *testing.T) {
	s := readySnapshot()
	s.RouteProxy = status.RouteProxy{Enabled: true, Listen: "127.0.0.1:7395", Enforcing: true, Allowing: false, RefusingReason: "stale"}
	if ev := status.Evaluate(s); !slices.Contains(ev.Reasons, status.ReasonRouteProxyNotForwarding) {
		t.Fatalf("snapshot does not carry the reason: %+v", ev)
	}
	raw, h := body(t, s)
	if h["overall"] != "ok" || h["reasons"] != nil {
		t.Fatalf("overall %v reasons %v", h["overall"], h["reasons"])
	}
	for _, leak := range []string{"route_proxy", "enforcing", "7395", "stale"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("body carries %q: %s", leak, raw)
		}
	}
	s.Routes.FailClosed = true
	if _, h := body(t, s); !slices.Equal(toStrings(h["reasons"]), []string{"routes_fail_closed"}) {
		t.Fatalf("other reasons must be kept: %v", h["reasons"])
	}
}
