package status

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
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

func newTestRegistry() (*Registry, *clock) {
	c := &clock{t: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)}
	r := New(Config{
		Version:      "1.2.3",
		ConnectorID:  "conn_abc",
		ControlPlane: "https://user:pw@api.verify.example:8443/base?q=1",
		StatePath:    "/state/state.json",
		Now:          c.now,
	})
	return r, c
}

func readyTunnel(r *Registry) {
	r.TunnelState(TunnelStarting, "", "127.0.0.1:20241")
	r.TunnelState(TunnelRunning, "", "")
	r.TunnelReadiness(boolPtr(true), 4, "")
}

func TestSnapshotAgentFields(t *testing.T) {
	r, c := newTestRegistry()
	c.advance(90 * time.Second)
	s := r.Snapshot()
	if s.Agent.Version != "1.2.3" || s.Agent.ConnectorID != "conn_abc" || s.Agent.StatePath != "/state/state.json" {
		t.Fatalf("agent = %+v", s.Agent)
	}
	if s.Agent.ControlPlaneHost != "api.verify.example:8443" {
		t.Fatalf("control plane host = %q (must be host only)", s.Agent.ControlPlaneHost)
	}
	if s.Agent.UptimeSeconds != 90 || s.Agent.PID == 0 || s.Agent.OS == "" {
		t.Fatalf("agent = %+v", s.Agent)
	}
}

func TestSnapshotJSONNamesAreStable(t *testing.T) {
	r, _ := newTestRegistry()
	raw, err := json.Marshal(r.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	if _, ok := top["generated_at"]; !ok || len(top) != 8 {
		t.Fatalf("top-level keys: %s", raw)
	}
	doc := map[string]map[string]any{}
	for k, v := range top {
		if k == "generated_at" {
			continue
		}
		var section map[string]any
		if err := json.Unmarshal(v, &section); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		doc[k] = section
	}
	want := map[string][]string{
		"overall":       {"state", "reasons"},
		"agent":         {"version", "os", "arch", "pid", "started_at", "uptime_seconds", "connector_id", "control_plane_host", "state_path", "stuck_loops"},
		"control_plane": {"last_heartbeat_attempt_at", "last_heartbeat_success_at", "last_http_status", "consecutive_failures", "last_error_kind", "health_report", "agent_version", "clock_skew_seconds", "last_round_trip_ms", "round_trips"},
		"routes":        {"count", "count_by_kind", "last_sync_attempt_at", "last_sync_success_at", "last_sync_error_kind", "fail_closed", "fail_closed_reason"},
		"tunnel":        {"state", "restart_count", "last_exit_reason", "transport_version", "metrics_address", "ready", "connections", "last_metrics_read_at", "last_metrics_error_kind", "backoff_seconds", "next_start_at"},
		"bridge":        {"enabled", "listen", "ldap_tls_mode", "ldap_server_name", "ldap_reachable", "ldap_checked_at", "ldap_error_kind", "directory_kind", "naming_contexts", "directory_info_read_at", "open_cursors", "secret_attributes_dropped", "jwks", "requests", "authentications", "hpke_key", "response_key", "lockout"},
		"route_proxy":   {"enabled", "listen", "max_age_seconds", "enforcing", "allowing", "refusing_reason", "list_confirmed_at", "requests"},
	}
	for section, keys := range want {
		got, ok := doc[section]
		if !ok {
			t.Fatalf("missing section %q in %s", section, raw)
		}
		for _, k := range keys {
			if _, ok := got[k]; !ok {
				t.Errorf("%s.%s missing", section, k)
			}
		}
		if len(got) != len(keys) {
			t.Errorf("%s has %d keys, want %d: %v", section, len(got), len(keys), got)
		}
	}
	if !strings.Contains(string(raw), `"reasons":[`) {
		t.Fatalf("reasons must be a list, never null: %s", raw)
	}
}

func TestOverallRules(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(r *Registry)
		state   string
		reasons []string
	}{
		{"fresh agent: tunnel not yet running", func(*Registry) {}, OverallDown, []string{ReasonTunnelNotRunning}},
		{"tunnel ready", readyTunnel, OverallOK, nil},
		{"tunnel running, readiness unknown", func(r *Registry) {
			r.TunnelState(TunnelRunning, "", "")
		}, OverallDegraded, []string{ReasonTunnelReadinessUnknown}},
		{"tunnel not ready", func(r *Registry) {
			r.TunnelState(TunnelRunning, "", "")
			r.TunnelReadiness(boolPtr(false), 0, "")
		}, OverallDown, []string{ReasonTunnelNotReady}},
		{"tunnel backing off", func(r *Registry) {
			readyTunnel(r)
			r.TunnelState(TunnelBackingOff, "exit_code_1", "")
		}, OverallDown, []string{ReasonTunnelNotRunning}},
		{"tunnel stopped", func(r *Registry) { r.TunnelState(TunnelStopped, "", "") }, OverallDown, []string{ReasonTunnelStopped}},
		{"first heartbeat failed", func(r *Registry) {
			readyTunnel(r)
			r.HeartbeatResult(0, "connect_failed")
		}, OverallDegraded, []string{ReasonHeartbeatFailing}},
		{"one failure after success is tolerated", func(r *Registry) {
			readyTunnel(r)
			r.HeartbeatResult(200, "")
			r.HeartbeatResult(503, "http_status")
		}, OverallOK, nil},
		{"threshold failures after success", func(r *Registry) {
			readyTunnel(r)
			r.HeartbeatResult(200, "")
			for range HeartbeatFailureThreshold {
				r.HeartbeatResult(503, "http_status")
			}
		}, OverallDegraded, []string{ReasonHeartbeatFailing}},
		{"recovered heartbeat", func(r *Registry) {
			readyTunnel(r)
			r.HeartbeatResult(0, "timeout")
			r.HeartbeatResult(0, "timeout")
			r.HeartbeatResult(200, "")
		}, OverallOK, nil},
		{"routes fail closed", func(r *Registry) {
			readyTunnel(r)
			r.RouteStateChanged(RouteState{FailClosed: true, FailClosedReason: "unauthorized"})
		}, OverallDegraded, []string{ReasonRoutesFailClosed}},
		{"bridge ldap unreachable", func(r *Registry) {
			readyTunnel(r)
			r.EnableBridge(BridgeInfo{Listen: "127.0.0.1:7391"}, nil)
			r.BridgeLDAPHealth(false, "unavailable")
		}, OverallDegraded, []string{ReasonLDAPUnreachable}},
		{"bridge ldap unchecked is not degraded", func(r *Registry) {
			readyTunnel(r)
			r.EnableBridge(BridgeInfo{Listen: "127.0.0.1:7391"}, nil)
		}, OverallOK, nil},
		{"bridge jwks fetch failed", func(r *Registry) {
			readyTunnel(r)
			r.EnableBridge(BridgeInfo{}, nil)
			r.BridgeJWKSFetch(false, nil)
		}, OverallDegraded, []string{ReasonJWKSUnavailable}},
		{"ldap health ignored when bridge disabled", func(r *Registry) {
			readyTunnel(r)
			r.BridgeLDAPHealth(false, "unavailable")
		}, OverallOK, nil},
		{"down and degraded together, down first", func(r *Registry) {
			r.TunnelState(TunnelRunning, "", "")
			r.TunnelReadiness(boolPtr(false), 0, "")
			r.HeartbeatResult(0, "dns")
			r.RouteStateChanged(RouteState{FailClosed: true, FailClosedReason: "invalid_response"})
		}, OverallDown, []string{ReasonTunnelNotReady, ReasonHeartbeatFailing, ReasonRoutesFailClosed}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := newTestRegistry()
			tc.setup(r)
			got := r.Snapshot().Overall
			if got.State != tc.state || !slices.Equal(got.Reasons, append([]string{}, tc.reasons...)) {
				t.Fatalf("overall = %+v, want %s %v", got, tc.state, tc.reasons)
			}
			if again := Evaluate(r.Snapshot()); again.State != got.State {
				t.Fatalf("Evaluate on a snapshot = %+v, registry = %+v", again, got)
			}
		})
	}
}

func TestTunnelRestartsAndReadinessReset(t *testing.T) {
	r, _ := newTestRegistry()
	readyTunnel(r)
	r.TunnelState(TunnelBackingOff, "exit_code_1", "")
	r.TunnelState(TunnelStarting, "", "127.0.0.1:20999")
	s := r.Snapshot().Tunnel
	if s.RestartCount != 1 || s.LastExitReason != "exit_code_1" || s.Ready != nil || s.Connections != 0 || s.MetricsAddress != "127.0.0.1:20999" {
		t.Fatalf("tunnel = %+v", s)
	}
	r.TunnelReadiness(nil, 0, "unreachable")
	if s := r.Snapshot().Tunnel; s.LastMetricsErrorKind != "unreachable" || s.Ready != nil || s.LastMetricsReadAt == nil {
		t.Fatalf("tunnel = %+v", s)
	}
}

func TestHeartbeatAndRouteBookkeeping(t *testing.T) {
	r, c := newTestRegistry()
	r.HeartbeatResult(200, "")
	c.advance(30 * time.Second)
	r.HeartbeatResult(502, "http_status")
	cp := r.Snapshot().ControlPlane
	if cp.ConsecutiveFailures != 1 || cp.LastHTTPStatus != 502 || cp.LastErrorKind != "http_status" ||
		cp.LastSuccessAt == nil || cp.LastAttemptAt == nil || !cp.LastAttemptAt.After(*cp.LastSuccessAt) {
		t.Fatalf("control plane = %+v", cp)
	}
	r.RouteSync("")
	r.RouteStateChanged(RouteState{Count: 3, CountByKind: map[string]int{"agent": 2, "first_party": 1}})
	r.RouteSync("http_503")
	rt := r.Snapshot().Routes
	if rt.Count != 3 || rt.CountByKind["agent"] != 2 || rt.CountByKind["first_party"] != 1 || rt.LastSyncErrorKind != "http_503" || rt.LastSyncSuccessAt == nil {
		t.Fatalf("routes = %+v", rt)
	}
	r.RouteStateChanged(RouteState{FailClosed: true, FailClosedReason: "not_found"})
	if rt := r.Snapshot().Routes; !rt.FailClosed || rt.FailClosedReason != "not_found" || rt.CountByKind["agent"] != 0 {
		t.Fatalf("routes = %+v", rt)
	}
}

func TestBridgeCountersAndGauge(t *testing.T) {
	r, _ := newTestRegistry()
	open := 0
	r.EnableBridge(BridgeInfo{Listen: "127.0.0.1:7391", LDAPTLSMode: "ldaps", LDAPServerName: "dc1"}, func() int { return open })
	r.BridgeAuth(true, "")
	r.BridgeAuth(false, "bad_aud")
	r.BridgeAuth(false, "bad_aud")
	r.BridgeAuth(false, "")
	for i := range maxDenyReasons + 5 {
		r.BridgeAuth(false, "reason_"+strings.Repeat("x", i))
	}
	r.BridgeJWKSFetch(true, []string{"k1", "k2"})
	r.BridgeJWKSFetch(false, nil)
	open = 3
	b := r.Snapshot().Bridge
	if !b.Enabled || b.Listen != "127.0.0.1:7391" || b.OpenCursors != 3 || b.Requests.Authorized != 1 {
		t.Fatalf("bridge = %+v", b)
	}
	if b.Requests.Denied != uint64(3+maxDenyReasons+5) || b.Requests.DeniedByReason["bad_aud"] != 2 || b.Requests.DeniedByReason["unknown"] != 1 {
		t.Fatalf("requests = %+v", b.Requests)
	}
	if len(b.Requests.DeniedByReason) > maxDenyReasons+1 || b.Requests.DeniedByReason["other"] == 0 {
		t.Fatalf("deny reasons not bounded: %d", len(b.Requests.DeniedByReason))
	}
	if b.JWKS.KeyCount != 2 || b.JWKS.LastFetchOK == nil || *b.JWKS.LastFetchOK || b.JWKS.LastSuccessAt == nil {
		t.Fatalf("jwks = %+v", b.JWKS)
	}
}

func TestSnapshotIsACopy(t *testing.T) {
	r, _ := newTestRegistry()
	r.EnableBridge(BridgeInfo{}, nil)
	r.BridgeAuth(false, "bad_sig")
	r.RouteStateChanged(RouteState{Count: 1, CountByKind: map[string]int{"agent": 1}})
	s := r.Snapshot()
	s.Bridge.Requests.DeniedByReason["bad_sig"] = 99
	s.Routes.CountByKind["agent"] = 99
	again := r.Snapshot()
	if again.Bridge.Requests.DeniedByReason["bad_sig"] != 1 || again.Routes.CountByKind["agent"] != 1 {
		t.Fatal("snapshot shares maps with the registry")
	}
}

// TestRegistryConcurrentUse is meant for -race.
func TestRegistryConcurrentUse(t *testing.T) {
	r, _ := newTestRegistry()
	r.EnableBridge(BridgeInfo{}, func() int { return 1 })
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				switch (i + j) % 7 {
				case 0:
					r.HeartbeatResult(200, "")
				case 1:
					r.TunnelState(TunnelRunning, "", "")
				case 2:
					r.TunnelReadiness(boolPtr(j%2 == 0), j, "")
				case 3:
					r.BridgeAuth(j%2 == 0, "bad_aud")
				case 4:
					r.RouteStateChanged(RouteState{Count: j})
				case 5:
					_, _ = json.Marshal(r.Snapshot())
				case 6:
					r.Ring().Add(Event{Event: "x"})
					_ = r.Events()
				}
			}
		}()
	}
	wg.Wait()
}

func TestHealthReportAndClockSkew(t *testing.T) {
	r, _ := newTestRegistry()
	readyTunnel(r)
	s := r.Snapshot()
	if s.ControlPlane.HealthReport != HealthReportUnknown || s.ControlPlane.ClockSkewSeconds != nil {
		t.Fatalf("initial = %+v", s.ControlPlane)
	}
	for in, want := range map[string]string{"stored": "stored", "rejected": "rejected", "absent": "absent", "": "unknown", "weird": "unknown"} {
		r.HealthReportResult(in)
		if got := r.Snapshot().ControlPlane.HealthReport; got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	cases := []struct {
		skew    time.Duration
		seconds int64
		state   string
	}{
		{-3400 * time.Millisecond, -3, OverallOK},
		{120 * time.Second, 120, OverallOK},
		{120600 * time.Millisecond, 121, OverallDegraded},
		{-121 * time.Second, -121, OverallDegraded},
	}
	for _, tc := range cases {
		r.ClockSkew(tc.skew)
		s := r.Snapshot()
		if *s.ControlPlane.ClockSkewSeconds != tc.seconds || s.Overall.State != tc.state {
			t.Errorf("skew %s: %d %+v", tc.skew, *s.ControlPlane.ClockSkewSeconds, s.Overall)
		}
		if tc.state == OverallDegraded && !slices.Equal(s.Overall.Reasons, []string{ReasonClockSkew}) {
			t.Errorf("reasons = %v", s.Overall.Reasons)
		}
	}
	s = r.Snapshot()
	*s.ControlPlane.ClockSkewSeconds = 0
	if *r.Snapshot().ControlPlane.ClockSkewSeconds == 0 {
		t.Fatal("snapshot shares the skew pointer")
	}
}

func TestAgentVersionIsAdvisory(t *testing.T) {
	r, _ := newTestRegistry()
	readyTunnel(r)
	before := r.Snapshot()
	if before.ControlPlane.AgentVersion != (AgentVersion{State: AgentVersionUnknown}) {
		t.Fatalf("initial = %+v", before.ControlPlane.AgentVersion)
	}
	r.AgentVersionStatus(AgentVersionUnsupported, "1.5.0", "1.6.0")
	s := r.Snapshot()
	if s.ControlPlane.AgentVersion != (AgentVersion{AgentVersionUnsupported, "1.5.0", "1.6.0"}) {
		t.Fatalf("agent version = %+v", s.ControlPlane.AgentVersion)
	}
	// The control plane refuses nothing on version, so the agent's own state does not change.
	if s.Overall.State != before.Overall.State || !slices.Equal(s.Overall.Reasons, before.Overall.Reasons) {
		t.Fatalf("overall changed: %+v -> %+v", before.Overall, s.Overall)
	}
	r.AgentVersionStatus("deprecated", "1.5.0", "1.6.0")
	if got := r.Snapshot().ControlPlane.AgentVersion; got != (AgentVersion{State: AgentVersionUnknown}) {
		t.Fatalf("unexpected state kept: %+v", got)
	}
}

func TestBridgeAuthenticationsAndHPKEKey(t *testing.T) {
	r := New(Config{Version: "1"})
	for _, res := range []string{"ok", "ok", "invalid_credentials", ""} {
		r.BridgeAuthentication(res, time.Millisecond)
	}
	for i := range 40 {
		r.BridgeAuthentication("code_"+strings.Repeat("x", i), time.Millisecond)
	}
	s := r.Snapshot().Bridge.Authentications
	if s.Total != 44 || s.ByResult["ok"] != 2 || s.ByResult["invalid_credentials"] != 1 || s.ByResult["unknown"] != 1 {
		t.Fatalf("authentications = %+v", s)
	}
	if len(s.ByResult) > maxAuthResults+1 || s.ByResult["other"] == 0 {
		t.Fatalf("by_result not bounded: %d keys", len(s.ByResult))
	}
	created := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	na := created.Add(24 * time.Hour)
	r.BridgeHPKEKey("kid-new", created, "kid-old", &na)
	k := r.Snapshot().Bridge.HPKEKey
	if k.KID != "kid-new" || !k.CreatedAt.Equal(created) || k.PreviousKID != "kid-old" || !k.PreviousNotAfter.Equal(na) {
		t.Fatalf("hpke key = %+v", k)
	}
	na = na.Add(time.Hour) // the snapshot holds its own copy
	if !r.Snapshot().Bridge.HPKEKey.PreviousNotAfter.Equal(created.Add(24 * time.Hour)) {
		t.Fatal("snapshot aliases the caller's time")
	}
}

func TestBridgeResponseKey(t *testing.T) {
	r := New(Config{Version: "1"})
	if k := r.Snapshot().Bridge.ResponseKey; k.KID != "" || k.CreatedAt != nil {
		t.Fatalf("response key before any = %+v", k)
	}
	created := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	na := created.Add(24 * time.Hour)
	r.BridgeResponseKey("rk-new", created, "rk-old", &na)
	k := r.Snapshot().Bridge.ResponseKey
	if k.KID != "rk-new" || !k.CreatedAt.Equal(created) || k.PreviousKID != "rk-old" || !k.PreviousNotAfter.Equal(na) {
		t.Fatalf("response key = %+v", k)
	}
	na = na.Add(time.Hour)
	if !r.Snapshot().Bridge.ResponseKey.PreviousNotAfter.Equal(created.Add(24 * time.Hour)) {
		t.Fatal("snapshot aliases the caller's time")
	}
}

func TestLoopLiveness(t *testing.T) {
	now := time.Unix(1000, 0)
	r := New(Config{Version: "1", Now: func() time.Time { return now }})
	if !r.Live() || len(r.Snapshot().Agent.StuckLoops) != 0 {
		t.Fatal("no loops registered: alive")
	}
	r.ExpectLoop(LoopSupervisor, 15*time.Second)
	r.ExpectLoop(LoopHeartbeat, 30*time.Second)
	r.LoopTick("unknown") // ignored
	now = now.Add(59 * time.Second)
	if !r.Live() {
		t.Fatal("stuck before 4 intervals")
	}
	now = now.Add(2 * time.Second) // supervisor 61 s without a tick
	if r.Live() || strings.Join(r.StuckLoops(), ",") != LoopSupervisor {
		t.Fatalf("stuck = %v", r.StuckLoops())
	}
	if got := r.Snapshot().Agent.StuckLoops; len(got) != 1 || got[0] != LoopSupervisor {
		t.Fatalf("snapshot stuck_loops = %v", got)
	}
	r.LoopTick(LoopSupervisor)
	if !r.Live() {
		t.Fatal("tick did not revive the loop")
	}
	now = now.Add(2 * time.Minute)
	r.LoopTick(LoopSupervisor)
	if strings.Join(r.StuckLoops(), ",") != LoopHeartbeat {
		t.Fatalf("stuck = %v", r.StuckLoops())
	}
}

func TestBridgeLockoutPolicy(t *testing.T) {
	r := New(Config{Version: "1"})
	if l := r.Snapshot().Bridge.Lockout; l.Policy != "unknown" || l.DirectoryThreshold != nil || l.ReadAt != nil {
		t.Fatalf("initial: %+v", l)
	}
	r.BridgeLockoutPolicy("domain", 5, 600, 5, 3, 600)
	l := r.Snapshot().Bridge.Lockout
	if l.Policy != "domain" || *l.DirectoryThreshold != 5 || *l.DirectoryDurationSeconds != 600 || l.ConfiguredMaxFailures != 5 ||
		l.EffectiveMaxFailures != 3 || l.EffectiveCooldownSeconds != 600 || !l.Reduced || l.ReadAt == nil {
		t.Fatalf("domain: %+v", l)
	}
	raw, _ := json.Marshal(l)
	for _, k := range []string{`"policy"`, `"directory_threshold"`, `"directory_lockout_duration_seconds"`, `"configured_max_failures"`,
		`"effective_max_failures"`, `"effective_cooldown_seconds"`, `"reduced"`, `"read_at"`} {
		if !strings.Contains(string(raw), k) {
			t.Fatalf("missing %s in %s", k, raw)
		}
	}
	r.BridgeLockoutPolicy("unreadable", -1, -1, 5, 5, 900)
	if l := r.Snapshot().Bridge.Lockout; l.DirectoryThreshold != nil || l.DirectoryDurationSeconds != nil || l.Reduced {
		t.Fatalf("unreadable: %+v", l)
	}
}

func TestSnapshotCountsDroppedSecretAttributes(t *testing.T) {
	r := New(Config{Version: "1.0.0"})
	if r.Snapshot().Bridge.SecretAttributesDropped != 0 {
		t.Fatal("count before the bridge is enabled")
	}
	r.EnableBridge(BridgeInfo{Listen: "127.0.0.1:7391", SecretAttributesDropped: 3}, nil)
	s := r.Snapshot()
	if s.Bridge.SecretAttributesDropped != 3 {
		t.Fatalf("count = %d", s.Bridge.SecretAttributesDropped)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"secret_attributes_dropped":3`) {
		t.Fatalf("json: %s", raw)
	}
	r.EnableBridge(BridgeInfo{SecretAttributesDropped: -1}, nil)
	if r.Snapshot().Bridge.SecretAttributesDropped != 0 {
		t.Fatal("negative count kept")
	}
}

func TestRouteProxyState(t *testing.T) {
	r, c := newTestRegistry()
	readyTunnel(r)
	if s := r.Snapshot(); s.RouteProxy.Enabled || s.Overall.State != OverallOK {
		t.Fatalf("off by default: %+v %+v", s.RouteProxy, s.Overall)
	}

	confirmed := c.now().Add(-time.Minute)
	list := RouteProxyList{Allowing: true, ConfirmedAt: &confirmed}
	r.EnableRouteProxy(RouteProxyInfo{Listen: "127.0.0.1:7395", MaxAge: 10 * time.Minute}, func() RouteProxyList { return list })
	s := r.Snapshot()
	if !s.RouteProxy.Enabled || s.RouteProxy.Enforcing || s.RouteProxy.MaxAgeSeconds != 600 || s.RouteProxy.Listen != "127.0.0.1:7395" {
		t.Fatalf("enabled, not serving yet: %+v", s.RouteProxy)
	}
	if s.Overall.State != OverallDegraded || !slices.Contains(s.Overall.Reasons, ReasonRouteProxyNotForwarding) {
		t.Fatalf("not serving must degrade: %+v", s.Overall)
	}

	r.RouteProxyServing(true)
	s = r.Snapshot()
	if !s.RouteProxy.Enforcing || !s.RouteProxy.Allowing || s.RouteProxy.RefusingReason != "" || s.Overall.State != OverallOK {
		t.Fatalf("serving and allowing: %+v %+v", s.RouteProxy, s.Overall)
	}
	if s.RouteProxy.ListConfirmedAt == nil || !s.RouteProxy.ListConfirmedAt.Equal(confirmed) {
		t.Fatalf("confirmed at = %v", s.RouteProxy.ListConfirmedAt)
	}

	list = RouteProxyList{Allowing: false, RefusingReason: "stale", ConfirmedAt: &confirmed}
	s = r.Snapshot()
	if s.RouteProxy.Allowing || s.RouteProxy.RefusingReason != "stale" || !slices.Contains(s.Overall.Reasons, ReasonRouteProxyNotForwarding) {
		t.Fatalf("refusing all: %+v %+v", s.RouteProxy, s.Overall)
	}

	r.RouteProxyRequest("forwarded", "")
	r.RouteProxyRequest("upstream_failed", "")
	r.RouteProxyRequest("refused", "unlisted_host")
	r.RouteProxyRequest("refused", "Not A Code")
	for i := range 40 {
		r.RouteProxyRequest("refused", fmt.Sprintf("reason_%d", i))
	}
	q := r.Snapshot().RouteProxy.Requests
	if q.Forwarded != 1 || q.UpstreamFailed != 1 || q.Refused != 42 || q.RefusedByReason["unlisted_host"] != 1 {
		t.Fatalf("requests = %+v", q)
	}
	if len(q.RefusedByReason) > maxProxyReasons+1 || q.RefusedByReason["other"] == 0 {
		t.Fatalf("refused_by_reason not bounded: %v", q.RefusedByReason)
	}

	r.RouteProxyServing(false)
	if s := r.Snapshot(); s.RouteProxy.Enforcing {
		t.Fatal("still enforcing after stop")
	}
}

func TestBridgeResponseSigningKey(t *testing.T) {
	r := New(Config{Version: "1"})
	r.BridgeResponseSigningKey("rk-old")
	r.BridgeResponseKey("rk-new", time.Now(), "rk-old", nil)
	if k := r.Snapshot().Bridge.ResponseKey; k.SigningKID != "rk-old" || k.KID != "rk-new" {
		t.Fatalf("response key = %+v", k)
	}
	r.BridgeResponseSigningKey("rk-new")
	if k := r.Snapshot().Bridge.ResponseKey; k.SigningKID != "rk-new" {
		t.Fatalf("response key = %+v", k)
	}
}
