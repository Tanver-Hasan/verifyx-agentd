package supervisor

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The test binary doubles as a fake cloudflared. TUNNEL_* variables pass the
// child environment allow-list, so the helper switch survives it.
func TestMain(m *testing.M) {
	if os.Getenv("TUNNEL_TEST_HELPER") == "1" {
		fakeCloudflared()
		return
	}
	if os.Getenv("TUNNEL_TEST_SLEEP") == "1" {
		time.Sleep(time.Minute)
		return
	}
	if orphanHelper() {
		return
	}
	os.Exit(m.Run())
}

type helperRecord struct {
	Args          []string `json:"args"`
	Token         string   `json:"token"`
	MetricsBound  bool     `json:"metrics_bound"`
	SecretEnvSeen bool     `json:"secret_env_seen"`
}

// fakeCloudflared records what it was started with, checks that it can bind
// the metrics address it was given, and exits 3.
func fakeCloudflared() {
	rec := helperRecord{Args: os.Args, Token: os.Getenv("TUNNEL_TOKEN"), SecretEnvSeen: os.Getenv("VERIFYX_TEST_SECRET") != ""}
	for i, a := range os.Args {
		if a == "--metrics" && i+1 < len(os.Args) {
			if ln, err := net.Listen("tcp", os.Args[i+1]); err == nil {
				rec.MetricsBound = true
				_ = ln.Close()
			}
		}
	}
	raw, _ := json.Marshal(rec)
	_ = os.WriteFile(os.Getenv("TUNNEL_TEST_OUT"), raw, 0o600)
	if os.Getenv("TUNNEL_TEST_PRINT") == "1" {
		for _, l := range fakeTransportOutput(rec.Token) {
			_, _ = os.Stderr.WriteString(l + "\n")
		}
		_, _ = os.Stdout.WriteString("plain stdout line without newline")
	}
	os.Exit(3)
}

type recorder struct {
	mu       sync.Mutex
	events   [][3]string
	backoffs []time.Duration
}

func (r *recorder) TunnelBackoff(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backoffs = append(r.backoffs, d)
}

func (r *recorder) TunnelState(state, exitReason, metricsAddr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, [3]string{state, exitReason, metricsAddr})
}

func (r *recorder) snapshot() [][3]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func TestRunPinsMetricsToLoopbackAndReportsTransitions(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "helper.json")
	t.Setenv("TUNNEL_TEST_HELPER", "1")
	t.Setenv("TUNNEL_TEST_OUT", out)
	t.Setenv("VERIFYX_TEST_SECRET", "must-not-reach-the-child")

	rec := &recorder{}
	sup, err := New(Config{Transport: exe, TunnelToken: "tok-123", Reporter: rec})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()

	deadline := time.Now().Add(20 * time.Second)
	for !slices.ContainsFunc(rec.snapshot(), func(e [3]string) bool { return e[0] == StateBackingOff }) {
		if time.Now().After(deadline) {
			t.Fatalf("no backing_off after the child exited: %v", rec.snapshot())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}

	events := rec.snapshot()
	if events[0][0] != StateStarting || events[1][0] != StateRunning || events[2] != [3]string{StateBackingOff, "exit_code_3", ""} {
		t.Fatalf("transitions = %v", events)
	}
	rec.mu.Lock()
	backoffs := slices.Clone(rec.backoffs)
	rec.mu.Unlock()
	if len(backoffs) == 0 || backoffs[0] != time.Second {
		t.Fatalf("backoffs = %v, want the first to be 1s", backoffs)
	}
	if events[len(events)-1][0] != StateStopped {
		t.Fatalf("last transition = %v", events[len(events)-1])
	}
	addr := events[0][2]
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" || sup.MetricsAddr() != addr {
		t.Fatalf("metrics address %q (current %q)", addr, sup.MetricsAddr())
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got helperRecord
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []string{"verifyx-transport", "tunnel", "--no-autoupdate", "--output", "json", "--metrics", addr, "run"}
	if !slices.Equal(got.Args, want) {
		t.Fatalf("argv = %v, want %v", got.Args, want)
	}
	if got.Token != "tok-123" || strings.Contains(strings.Join(got.Args, " "), "tok-123") {
		t.Fatalf("token handling: env=%q argv=%v", got.Token, got.Args)
	}
	if !got.MetricsBound {
		t.Fatal("the child could not bind the metrics address it was given")
	}
	if got.SecretEnvSeen {
		t.Fatal("child saw a withheld variable")
	}
}

func TestNewValidatesMetricsAddress(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:20241", ":20241", "10.1.2.3:20241", "nope"} {
		if _, err := New(Config{TunnelToken: "t", MetricsAddr: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"", MetricsAuto, "127.0.0.1:20241", "[::1]:20241"} {
		if _, err := New(Config{TunnelToken: "t", MetricsAddr: ok}); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty token accepted")
	}
}

func TestTransportArgsNeverCarryTheToken(t *testing.T) {
	args := transportArgs("127.0.0.1:1")
	if !slices.Equal(args, []string{"verifyx-transport", "tunnel", "--no-autoupdate", "--output", "json", "--metrics", "127.0.0.1:1", "run"}) {
		t.Fatalf("args = %v", args)
	}
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"cloudflared version 2026.6.0 (built 2026-06-08T11:16 UTC)\n": "2026.6.0",
		"cloudflared version 2025.7.0":                                "2025.7.0",
		"nothing here":                                                "",
	} {
		if got := ParseVersion(in); got != want {
			t.Errorf("ParseVersion(%q) = %q", in, got)
		}
	}
}

func TestBaseEnvHasNoToken(t *testing.T) {
	env := baseEnv([]string{"PATH=/bin", "TUNNEL_TOKEN=x", "TUNNEL_LOGLEVEL=info"}, "linux")
	if !slices.Equal(env, []string{"PATH=/bin", "TUNNEL_LOGLEVEL=info"}) {
		t.Fatalf("env = %v", env)
	}
}

func TestSupervisorTicksWhileWaitingAndBackingOff(t *testing.T) {
	t.Setenv("TUNNEL_TEST_SLEEP", "1")
	var mu sync.Mutex
	ticks := 0
	s, err := New(Config{Transport: os.Args[0], TunnelToken: "t", OnTick: func() {
		mu.Lock()
		ticks++
		mu.Unlock()
	}})
	if err != nil {
		t.Fatal(err)
	}
	s.tickEvery = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = s.Run(ctx)
	mu.Lock()
	defer mu.Unlock()
	// One tick per loop start plus one per 20 ms while cloudflared runs.
	if ticks < 5 {
		t.Fatalf("ticks = %d", ticks)
	}
}
