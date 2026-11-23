package status

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPercentilesNearestRank(t *testing.T) {
	var v []int64
	for i := int64(100); i >= 1; i-- { // unsorted on purpose
		v = append(v, i)
	}
	got := Percentiles(v)
	if got != (Latency{Samples: 100, P50: 50, P95: 95, Max: 100}) {
		t.Fatalf("1..100 = %+v", got)
	}
	if v[0] != 100 {
		t.Fatal("Percentiles sorted its input")
	}
	for _, tc := range []struct {
		in   []int64
		want Latency
	}{
		{nil, Latency{}},
		{[]int64{7}, Latency{1, 7, 7, 7}},
		{[]int64{10, 20}, Latency{2, 10, 20, 20}},
		{[]int64{1, 2, 3, 4, 5, 6, 7, 8, 9, 1000}, Latency{10, 5, 1000, 1000}},
	} {
		if got := Percentiles(tc.in); got != tc.want {
			t.Errorf("%v = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestCredentialCheckInstrumentationIsBounded(t *testing.T) {
	c := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	r := New(Config{Now: func() time.Time { return c }})
	r.EnableBridge(BridgeInfo{}, nil)
	for i := range 10 * LatencyWindow {
		r.BridgeAuthentication("invalid_credentials", time.Duration(i)*time.Millisecond)
	}
	if cap(r.latencies.buf) != LatencyWindow || len(r.latencies.buf) != LatencyWindow {
		t.Fatalf("latency ring grew to %d", cap(r.latencies.buf))
	}
	s := r.Snapshot().Bridge.Authentications
	if s.Latency.Samples != LatencyWindow || len(s.RecentMS) != RecentLatencies {
		t.Fatalf("window %d recent %d", s.Latency.Samples, len(s.RecentMS))
	}
	// Only the last LatencyWindow durations count: 1152..1279 ms.
	last := int64(10*LatencyWindow - 1)
	if s.Latency.Max != last || s.RecentMS[len(s.RecentMS)-1] != last || s.Latency.P50 != last-LatencyWindow/2 {
		t.Fatalf("latency = %+v recent tail %d", s.Latency, s.RecentMS[len(s.RecentMS)-1])
	}
	if s.LastSuccessAt != nil || s.LastCheckAt == nil {
		t.Fatal("last success set without an ok result")
	}
	r.BridgeAuthentication("ok", 3*time.Millisecond)
	if s := r.Snapshot().Bridge.Authentications; s.LastSuccessAt == nil || !s.LastSuccessAt.Equal(c) {
		t.Fatal("last success not recorded")
	}
	for range 5 * RoundTripHistory {
		r.HeartbeatRoundTrip(42 * time.Millisecond)
	}
	if len(r.roundTrips) != RoundTripHistory {
		t.Fatal("round-trip history grew")
	}
	cp := r.Snapshot().ControlPlane
	if len(cp.RoundTrips) != RoundTripHistory || cp.LastRoundTripMS == nil || *cp.LastRoundTripMS != 42 {
		t.Fatalf("round trips = %d %v", len(cp.RoundTrips), cp.LastRoundTripMS)
	}
}

func TestInstrumentationHoldsNoIdentities(t *testing.T) {
	r := New(Config{})
	r.EnableBridge(BridgeInfo{}, nil)
	ident := "CN=FAKE-USER,DC=corp,DC=example"
	r.BridgeAuthentication("ok", time.Millisecond)
	r.BridgeLDAPHealth(false, "bind failed for "+ident)
	r.BridgeDirectoryInfo("active directory "+ident, 3)
	many := []string{"kid with space", strings.Repeat("k", MaxKeyIDLength+1), "\x00bad"}
	for i := range 40 {
		many = append(many, "kid-"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	r.BridgeJWKSFetch(true, many)
	r.SetBridgeGauges(func() int { return 2 }, func() int { return 1 })
	s := r.Snapshot()
	if s.Bridge.LDAPErrorKind != "other" || s.Bridge.DirectoryKind != "other" || s.Bridge.NamingContexts != 3 {
		t.Fatalf("codes not sanitised: %q %q", s.Bridge.LDAPErrorKind, s.Bridge.DirectoryKind)
	}
	if len(s.Bridge.JWKS.KeyIDs) != MaxKeyIDs || s.Bridge.JWKS.KeyCount != len(many) {
		t.Fatalf("key ids = %d (count %d)", len(s.Bridge.JWKS.KeyIDs), s.Bridge.JWKS.KeyCount)
	}
	for _, k := range s.Bridge.JWKS.KeyIDs {
		if strings.ContainsAny(k, " \x00") || len(k) > MaxKeyIDLength {
			t.Fatalf("kid %q kept", k)
		}
	}
	if a := s.Bridge.Authentications; a.InFlight != 2 || a.ThrottledUsers != 1 {
		t.Fatalf("gauges = %+v", a)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "FAKE-USER") {
		t.Fatalf("identity in the snapshot: %s", raw)
	}
	r.BridgeLDAPHealth(true, "")
	if r.Snapshot().Bridge.LDAPErrorKind != "" {
		t.Fatal("error kind kept after a healthy check")
	}
}

func TestTunnelBackoffClearsOnStart(t *testing.T) {
	c := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	r := New(Config{Now: func() time.Time { return c }})
	r.TunnelState(TunnelBackingOff, "exit_code_1", "")
	r.TunnelBackoff(8 * time.Second)
	tn := r.Snapshot().Tunnel
	if tn.BackoffSeconds != 8 || tn.NextStartAt == nil || !tn.NextStartAt.Equal(c.Add(8*time.Second)) {
		t.Fatalf("backoff = %+v", tn)
	}
	r.TunnelState(TunnelStarting, "", "127.0.0.1:1")
	if tn := r.Snapshot().Tunnel; tn.BackoffSeconds != 0 || tn.NextStartAt != nil {
		t.Fatalf("backoff kept after start: %+v", tn)
	}
}
