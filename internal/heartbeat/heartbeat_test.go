package heartbeat

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// controlPlane is a stand-in that records bodies and answers with a
// configurable status, body and Date header.
type controlPlane struct {
	mu     sync.Mutex
	bodies [][]byte
	status int
	reply  string
	date   string
	srv    *httptest.Server
}

func newControlPlane(t *testing.T) *controlPlane {
	t.Helper()
	cp := &controlPlane{status: http.StatusOK, reply: `{"ok":true,"health":"stored"}`}
	cp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/connectors/con_1/heartbeat" || r.Header.Get("Authorization") != "Bearer agt_test" {
			t.Errorf("unexpected request %s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		raw, _ := io.ReadAll(r.Body)
		cp.mu.Lock()
		cp.bodies = append(cp.bodies, raw)
		status, reply, date := cp.status, cp.reply, cp.date
		cp.mu.Unlock()
		switch date {
		case "":
		case "none":
			w.Header()["Date"] = nil // suppress the server's own Date
		default:
			w.Header()["Date"] = []string{date}
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(cp.srv.Close)
	return cp
}

func (cp *controlPlane) set(status int, reply, date string) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.status, cp.reply, cp.date = status, reply, date
}

type outcome struct {
	status  int
	errKind string
}

type recorder struct {
	mu      sync.Mutex
	results []outcome
	health  []string
	skews   []time.Duration
	rtts    []time.Duration
	version []VersionStatus
}

func (r *recorder) AgentVersionStatus(state, minimum, latest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.version = append(r.version, VersionStatus{state, minimum, latest})
}

func (r *recorder) HeartbeatRoundTrip(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rtts = append(r.rtts, d)
}

func (r *recorder) HeartbeatResult(status int, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, outcome{status, errKind})
}

func (r *recorder) HealthReportResult(result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health = append(r.health, result)
}

func (r *recorder) ClockSkew(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skews = append(r.skews, d)
}

func newSender(url string) (*Sender, *recorder) {
	s := New(url, "con_1", "agt_test", "1.4.0", time.Hour)
	rec := &recorder{}
	s.SetReporter(rec)
	return s, rec
}

func healthPayload() Payload {
	ready := true
	return Payload{Health: &Health{Overall: "ok", OS: "linux", Arch: "amd64",
		Tunnel: &TunnelHealth{Ready: &ready, Connections: 2}, Bridge: &BridgeHealth{}}}
}

func TestBodyCarriesVersionAndHealthOnEveryHeartbeat(t *testing.T) {
	cp := newControlPlane(t)
	s, _ := newSender(cp.srv.URL)
	s.send(context.Background(), Payload{Version: "ignored", Health: healthPayload().Health})
	s.send(context.Background(), Payload{Health: healthPayload().Health})
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.bodies) != 2 || !bytes.Equal(cp.bodies[0], cp.bodies[1]) {
		t.Fatalf("bodies = %s", cp.bodies)
	}
	var doc map[string]any
	if err := json.Unmarshal(cp.bodies[0], &doc); err != nil {
		t.Fatal(err)
	}
	// Only contract keys; no legacy agents/routes counts.
	for k := range doc {
		if k != "version" && k != "health" {
			t.Fatalf("unexpected top-level key %q in %s", k, cp.bodies[0])
		}
	}
	h := doc["health"].(map[string]any)
	for k := range h {
		if !slices.Contains([]string{"overall", "reasons", "uptime_seconds", "os", "arch", "tunnel", "routes", "bridge", "clock_skew_seconds"}, k) {
			t.Fatalf("unexpected health key %q", k)
		}
	}
	if string(cp.bodies[0]) != `{"version":"1.4.0","health":{"overall":"ok","os":"linux","arch":"amd64","tunnel":{"ready":true,"connections":2},"bridge":{"enabled":false}}}` {
		t.Fatalf("body = %s", cp.bodies[0])
	}
}

func TestRunSendsImmediatelyThenOnTicks(t *testing.T) {
	cp := newControlPlane(t)
	s := New(cp.srv.URL, "con_1", "agt_test", "", 5*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx, healthPayload)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		cp.mu.Lock()
		n := len(cp.bodies)
		cp.mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("heartbeats not sent")
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	<-done
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if !strings.Contains(string(cp.bodies[0]), `"version":"dev"`) {
		t.Fatalf("empty version not defaulted: %s", cp.bodies[0])
	}
}

func TestResponseShapes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		reply  string
		result string // "" means no health result reported
		kind   string
	}{
		{"stored", 200, `{"ok":true,"health":"stored"}`, "stored", ""},
		{"rejected", 200, `{"ok":true,"health":"rejected"}`, "rejected", ""},
		{"absent", 200, `{"ok":true,"health":"absent"}`, "absent", ""},
		{"older control plane: empty body", 200, ``, "unknown", ""},
		{"older control plane: other JSON", 200, `{"ok":true}`, "unknown", ""},
		{"non-JSON", 200, `<html>ok</html>`, "unknown", ""},
		{"unknown value", 200, `{"health":"maybe"}`, "unknown", ""},
		{"wrong type", 200, `{"health":42}`, "unknown", ""},
		{"oversized", 200, `{"health":"stored","pad":"` + strings.Repeat("x", maxResponseBytes) + `"}`, "unknown", ""},
		{"invalid version", 400, `{"error":"invalid version"}`, "", "http_status"},
		{"server error", 503, ``, "", "http_status"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := newControlPlane(t)
			cp.set(tc.status, tc.reply, "")
			s, rec := newSender(cp.srv.URL)
			s.send(context.Background(), healthPayload())
			if len(rec.results) != 1 || rec.results[0] != (outcome{tc.status, tc.kind}) {
				t.Fatalf("results = %+v", rec.results)
			}
			if tc.result == "" {
				if len(rec.health) != 0 {
					t.Fatalf("health result after a failed heartbeat: %v", rec.health)
				}
				return
			}
			if !slices.Equal(rec.health, []string{tc.result}) {
				t.Fatalf("health = %v", rec.health)
			}
		})
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestRejectedWarningIsRateLimited(t *testing.T) {
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(prev)

	cp := newControlPlane(t)
	cp.set(200, `{"ok":true,"health":"rejected"}`, "")
	s, _ := newSender(cp.srv.URL)
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	for range 3 {
		s.send(context.Background(), healthPayload())
		now = now.Add(time.Minute)
	}
	if n := strings.Count(logs.String(), `"event":"agentd_health_rejected"`); n != 1 {
		t.Fatalf("warnings in 3 minutes = %d", n)
	}
	now = now.Add(rejectedWarnEvery)
	s.send(context.Background(), healthPayload())
	if n := strings.Count(logs.String(), `"event":"agentd_health_rejected"`); n != 2 {
		t.Fatalf("warnings after 10 minutes = %d", n)
	}
	// The older-control-plane case produces no warning at all.
	logs2 := &lockedBuffer{}
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs2, nil)))
	cp.set(200, ``, "")
	s.send(context.Background(), healthPayload())
	if logs2.String() != "" {
		t.Fatalf("older control plane produced logs: %s", logs2.String())
	}
}

func TestClockSkewFromDateHeader(t *testing.T) {
	cp := newControlPlane(t)
	s, rec := newSender(cp.srv.URL)
	local := time.Date(2026, 11, 22, 12, 0, 10, 0, time.UTC)
	calls := 0
	// sent 12:00:10.0, received 12:00:11.0: midpoint 12:00:10.5.
	s.now = func() time.Time {
		calls++
		if calls%2 == 1 {
			return local
		}
		return local.Add(time.Second)
	}
	// Server says 12:00:13 (truncated): taken as 12:00:13.5, so local is 3 s behind.
	cp.set(200, `{"ok":true,"health":"stored"}`, "Sun, 22 Nov 2026 12:00:13 GMT")
	s.send(context.Background(), healthPayload())
	if len(rec.skews) != 1 || rec.skews[0] != -3*time.Second {
		t.Fatalf("skews = %v", rec.skews)
	}
	// No or bad Date: no measurement. A failed heartbeat: no measurement.
	for _, date := range []string{"none", "yesterday"} {
		cp.set(200, `{}`, date)
		s.send(context.Background(), healthPayload())
	}
	cp.set(503, ``, "Sun, 22 Nov 2026 12:00:13 GMT")
	s.send(context.Background(), healthPayload())
	if len(rec.skews) != 1 {
		t.Fatalf("skews = %v", rec.skews)
	}
}

func TestMeasureSkew(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	date := base.Format(http.TimeFormat)
	if d, ok := MeasureSkew(base.Add(100*time.Second), base.Add(102*time.Second), date); !ok || d != 100500*time.Millisecond {
		t.Fatalf("ahead: %v %v", d, ok)
	}
	if _, ok := MeasureSkew(base.Add(time.Second), base, date); ok {
		t.Fatal("received before sent accepted")
	}
}

func TestNetworkFailureReportsKindOnly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	s, rec := newSender("http://" + addr)
	s.send(context.Background(), healthPayload())
	if len(rec.results) != 1 || rec.results[0] != (outcome{0, "connect_failed"}) || len(rec.health) != 0 || len(rec.skews) != 0 {
		t.Fatalf("results %+v health %v skews %v", rec.results, rec.health, rec.skews)
	}
}

func TestSanitizeVersionAndPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"1.4.0":                 "1.4.0",
		"":                      "dev",
		"1.4.0\n":               "1.4.0?",
		"v1-ä":                  "v1-?",
		strings.Repeat("9", 80): strings.Repeat("9", 64),
	} {
		if got := SanitizeVersion(in); got != want {
			t.Errorf("SanitizeVersion(%q) = %q", in, got)
		}
	}
	if got := Printable("ab\x00\x7f€", 32); got != "ab???" {
		t.Fatalf("Printable = %q", got)
	}
}

func TestBridgeHealthJSON(t *testing.T) {
	off, _ := json.Marshal(BridgeHealth{Enabled: false, OpenCursors: 9, TLSMode: "ldaps"})
	if string(off) != `{"enabled":false}` {
		t.Fatalf("off = %s", off)
	}
	on, _ := json.Marshal(BridgeHealth{Enabled: true, TLSMode: "bogus", OpenCursors: 1, DeniedRequests: 2})
	if string(on) != `{"enabled":true,"ldap_reachable":null,"tls_mode":null,"open_cursors":1,"denied_requests":2}` {
		t.Fatalf("on = %s", on)
	}
}

func TestBridgeKeysShapeAndBound(t *testing.T) {
	cp := newControlPlane(t)
	s, _ := newSender(cp.srv.URL)
	na := int64(1_800_086_400)
	keys := []BridgeKey{
		{KID: "kid-new", KEM: 32, KDF: 1, AEAD: 3, PublicKey: "pub-new", CreatedAt: 1_800_000_000},
		{KID: "kid-old", KEM: 32, KDF: 1, AEAD: 3, PublicKey: "pub-old", CreatedAt: 1_700_000_000, NotAfter: &na},
		{KID: "kid-extra", KEM: 32, KDF: 1, AEAD: 3, PublicKey: "pub-extra", CreatedAt: 1},
	}
	s.send(context.Background(), Payload{BridgeKeys: keys})
	s.send(context.Background(), Payload{})
	cp.mu.Lock()
	defer cp.mu.Unlock()
	want := `{"version":"1.4.0","bridge_keys":[` +
		`{"kid":"kid-new","kem":32,"kdf":1,"aead":3,"public_key":"pub-new","created_at":1800000000,"not_after":null},` +
		`{"kid":"kid-old","kem":32,"kdf":1,"aead":3,"public_key":"pub-old","created_at":1700000000,"not_after":1800086400}]}`
	if string(cp.bodies[0]) != want {
		t.Fatalf("body = %s", cp.bodies[0])
	}
	if strings.Contains(string(cp.bodies[1]), "bridge_keys") {
		t.Fatalf("bridge_keys sent without keys: %s", cp.bodies[1])
	}
}

func TestBridgeResponseKeysShapeAndBound(t *testing.T) {
	cp := newControlPlane(t)
	s, _ := newSender(cp.srv.URL)
	na := int64(1_800_086_400)
	keys := []BridgeResponseKey{
		{KID: "rk-new", Alg: "ES256", Crv: "P-256", X: "x-new", Y: "y-new", CreatedAt: 1_800_000_000},
		{KID: "rk-old", Alg: "ES256", Crv: "P-256", X: "x-old", Y: "y-old", CreatedAt: 1_700_000_000, NotAfter: &na},
		{KID: "rk-extra", Alg: "ES256", Crv: "P-256", X: "x", Y: "y", CreatedAt: 1},
	}
	s.send(context.Background(), Payload{BridgeKeys: []BridgeKey{{KID: "kid", KEM: 32, KDF: 1, AEAD: 3, PublicKey: "pub", CreatedAt: 1}}, BridgeResponseKeys: keys})
	s.send(context.Background(), Payload{})
	cp.mu.Lock()
	defer cp.mu.Unlock()
	want := `{"version":"1.4.0","bridge_keys":[{"kid":"kid","kem":32,"kdf":1,"aead":3,"public_key":"pub","created_at":1,"not_after":null}],` +
		`"bridge_response_keys":[` +
		`{"kid":"rk-new","alg":"ES256","crv":"P-256","x":"x-new","y":"y-new","created_at":1800000000,"not_after":null},` +
		`{"kid":"rk-old","alg":"ES256","crv":"P-256","x":"x-old","y":"y-old","created_at":1700000000,"not_after":1800086400}]}`
	if string(cp.bodies[0]) != want {
		t.Fatalf("body = %s", cp.bodies[0])
	}
	if strings.Contains(string(cp.bodies[1]), "bridge_response_keys") {
		t.Fatalf("bridge_response_keys sent without keys: %s", cp.bodies[1])
	}
}

func TestRunTicksEveryIteration(t *testing.T) {
	cp := newControlPlane(t)
	s := New(cp.srv.URL, "con_1", "agt_test", "1.4.0", 10*time.Millisecond)
	var mu sync.Mutex
	ticks := 0
	s.SetTick(func() {
		mu.Lock()
		ticks++
		mu.Unlock()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	s.Run(ctx, func() Payload { return Payload{} })
	mu.Lock()
	defer mu.Unlock()
	if ticks < 3 {
		t.Fatalf("ticks = %d", ticks)
	}
}

func TestRoundTripReportedOnlyWithAResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fail") != "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"health":"stored"}`))
	}))
	defer srv.Close()
	s, rec := newSender(srv.URL)
	clock := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	s.now = func() time.Time { clock = clock.Add(25 * time.Millisecond); return clock }
	s.send(context.Background(), healthPayload())
	srv.Close()
	s.send(context.Background(), healthPayload()) // no response: no round trip
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.rtts) != 1 || rec.rtts[0] != 25*time.Millisecond {
		t.Fatalf("round trips = %v", rec.rtts)
	}
	if len(rec.results) != 2 || rec.results[1].status != 0 {
		t.Fatalf("results = %v", rec.results)
	}
}

func TestVersionStatusFromResponse(t *testing.T) {
	cases := []struct {
		name  string
		reply string
		want  VersionStatus
	}{
		{"unsupported", `{"ok":true,"health":"stored","version_status":{"state":"unsupported","minimum":"1.5.0","latest":"1.6.0"}}`,
			VersionStatus{VersionUnsupported, "1.5.0", "1.6.0"}},
		{"update available, no minimum", `{"health":"stored","version_status":{"state":"update_available","minimum":null,"latest":"1.6.0"}}`,
			VersionStatus{VersionUpdateAvailable, "", "1.6.0"}},
		{"current", `{"health":"stored","version_status":{"state":"current","minimum":null,"latest":null}}`,
			VersionStatus{VersionCurrent, "", ""}},
		{"older control plane", `{"ok":true,"health":"stored"}`, VersionStatus{State: VersionUnknown}},
		{"empty body", ``, VersionStatus{State: VersionUnknown}},
		{"unknown state", `{"version_status":{"state":"deprecated","latest":"9.9.9"}}`, VersionStatus{State: VersionUnknown}},
		{"wrong shape", `{"version_status":"current"}`, VersionStatus{State: VersionUnknown}},
		{"control characters and length are sanitised", `{"version_status":{"state":"update_available","latest":"1.6.0\n` + strings.Repeat("x", 80) + `"}}`,
			VersionStatus{VersionUpdateAvailable, "", Printable("1.6.0\n"+strings.Repeat("x", 80), 64)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := newControlPlane(t)
			cp.set(200, tc.reply, "")
			s, rec := newSender(cp.srv.URL)
			s.send(context.Background(), healthPayload())
			if !slices.Equal(rec.version, []VersionStatus{tc.want}) {
				t.Fatalf("version = %+v, want %+v", rec.version, tc.want)
			}
		})
	}
}

func TestVersionStatusNotReportedAfterAFailedHeartbeat(t *testing.T) {
	cp := newControlPlane(t)
	cp.set(503, `{"version_status":{"state":"unsupported"}}`, "")
	s, rec := newSender(cp.srv.URL)
	s.send(context.Background(), healthPayload())
	if len(rec.version) != 0 {
		t.Fatalf("version reported after a failed heartbeat: %+v", rec.version)
	}
}

func TestVersionChangeLoggedOnce(t *testing.T) {
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	defer slog.SetDefault(prev)

	cp := newControlPlane(t)
	cp.set(200, `{"health":"stored","version_status":{"state":"unsupported","minimum":"1.5.0","latest":null}}`, "")
	s, _ := newSender(cp.srv.URL)
	for range 3 {
		s.send(context.Background(), healthPayload())
	}
	if n := strings.Count(logs.String(), `"event":"agentd_version_unsupported"`); n != 1 {
		t.Fatalf("unsupported warnings over 3 heartbeats = %d: %s", n, logs.String())
	}
	if !strings.Contains(logs.String(), `"minimum_version":"1.5.0"`) || !strings.Contains(logs.String(), `"version":"1.4.0"`) {
		t.Fatalf("warning lacks the versions: %s", logs.String())
	}
	cp.set(200, `{"health":"stored","version_status":{"state":"update_available","minimum":null,"latest":"1.6.0"}}`, "")
	s.send(context.Background(), healthPayload())
	s.send(context.Background(), healthPayload())
	if n := strings.Count(logs.String(), `"event":"agentd_update_available"`); n != 1 {
		t.Fatalf("update notices = %d", n)
	}
	if strings.Contains(logs.String(), "agt_test") {
		t.Fatal("the agent token reached the log")
	}
}

// The bridge_response_keys result reaches the hook with the kids sent, for
// every known value; anything else, an older body, a failed heartbeat and a
// heartbeat without response keys do not confirm.
func TestResponseKeysResultHook(t *testing.T) {
	cp := newControlPlane(t)
	s, _ := newSender(cp.srv.URL)
	type call struct {
		kids   []string
		result string
	}
	var calls []call
	s.SetResponseKeysHook(func(kids []string, result string) { calls = append(calls, call{kids, result}) })
	keys := []BridgeResponseKey{{KID: "rk-new"}, {KID: "rk-old"}}
	for _, c := range []struct{ reply, want string }{
		{`{"ok":true,"bridge_response_keys":"stored"}`, KeysResultStored},
		{`{"ok":true,"bridge_response_keys":"unchanged"}`, KeysResultUnchanged},
		{`{"ok":true,"bridge_response_keys":"rejected"}`, KeysResultRejected},
		{`{"ok":true,"bridge_response_keys":"absent"}`, KeysResultAbsent},
		{`{"ok":true,"bridge_response_keys":"cleared"}`, KeysResultCleared},
		{`{"ok":true,"bridge_response_keys":"STORED"}`, KeysResultUnknown},
		{`{"ok":true,"bridge_response_keys":true}`, KeysResultUnknown},
		{`{"ok":true}`, KeysResultUnknown},
		{``, KeysResultUnknown},
	} {
		calls = nil
		cp.set(http.StatusOK, c.reply, "")
		s.send(context.Background(), Payload{BridgeResponseKeys: keys})
		if len(calls) != 1 || calls[0].result != c.want || strings.Join(calls[0].kids, ",") != "rk-new,rk-old" {
			t.Fatalf("reply %s: calls = %+v", c.reply, calls)
		}
	}
	calls = nil
	cp.set(http.StatusOK, `{"ok":true,"bridge_response_keys":"stored"}`, "")
	s.send(context.Background(), Payload{})
	cp.set(http.StatusInternalServerError, `{"bridge_response_keys":"stored"}`, "")
	s.send(context.Background(), Payload{BridgeResponseKeys: keys})
	if len(calls) != 0 {
		t.Fatalf("hook called without keys or for a failed heartbeat: %+v", calls)
	}
	for r, want := range map[string]bool{KeysResultStored: true, KeysResultUnchanged: true, KeysResultRejected: false,
		KeysResultAbsent: false, KeysResultCleared: false, KeysResultUnknown: false} {
		if KeysAccepted(r) != want {
			t.Fatalf("KeysAccepted(%q) = %v", r, !want)
		}
	}
}
