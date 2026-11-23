package supervisor

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTransportOutput is what the fake transport prints on stderr: the
// upstream JSON log format, a text-format line, and a line that is neither.
func fakeTransportOutput(token string) []string {
	return []string{
		`{"level":"info","time":"2026-11-17T15:11:01Z","message":"Starting tunnel tunnelID=abc"}`,
		`{"level":"warn","time":"2026-11-17T15:11:01Z","message":"Thank you for trying Cloudflare Tunnel. Cloudflare, Inc. says hello from cloudflared"}`,
		`{"level":"info","time":"2026-11-17T15:11:02Z","connIndex":0,"connection":"c1","event":0,"ip":"198.41.200.13","location":"sjc01","protocol":"quic","message":"Registered tunnel connection"}`,
		`{"level":"error","time":"2026-11-17T15:11:03Z","connIndex":1,"error":"dial udp region1.v2.argotunnel.com:7844: timeout","message":"Serve tunnel error"}`,
		`{"level":"info","time":"2026-11-17T15:11:04Z","message":"echo ` + token + `"}`,
		`2026-11-17T15:11:05Z WRN Update check against update.argotunnel.com failed`,
		`panic: something odd happened in cloudflared`,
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

// runFake runs the fake transport once at the given log level and returns
// the agent's log output and the raw lines handed to RawOutput.
func runFake(t *testing.T, level slog.Level) (string, []string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TUNNEL_TEST_HELPER", "1")
	t.Setenv("TUNNEL_TEST_PRINT", "1")
	t.Setenv("TUNNEL_TEST_OUT", filepath.Join(t.TempDir(), "helper.json"))
	var logs lockedBuffer
	var mu sync.Mutex
	var raw []string
	rec := &recorder{}
	sup, err := New(Config{
		Transport: exe, TunnelToken: "tok-secret-123", Reporter: rec,
		Logger: slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: level})),
		RawOutput: func(l string) {
			mu.Lock()
			raw = append(raw, l)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	deadline := time.Now().Add(20 * time.Second)
	for !slices.ContainsFunc(rec.snapshot(), func(e [3]string) bool { return e[0] == StateBackingOff }) {
		if time.Now().After(deadline) {
			t.Fatal("the fake transport did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	return logs.String(), slices.Clone(raw)
}

func TestTransportOutputIsNeutralAtDefaultLevel(t *testing.T) {
	logs, raw := runFake(t, slog.LevelInfo)
	lower := strings.ToLower(logs)
	for _, banned := range []string{"cloudflare", "argotunnel", "tok-secret-123", "agentd_transport_output"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("default-level log contains %q:\n%s", banned, logs)
		}
	}
	for _, want := range []string{
		`"event":"agentd_transport_connected","conn_index":0,"location":"sjc01","protocol":"quic"`,
		`"event":"agentd_transport_disconnected","conn_index":1`,
		`[connector network host]`,
		`transport: Thank you for trying connector transport. connector network says hello from transport`,
		`"event":"agentd_transport_log"`,
		`transport: panic: something odd happened in transport`,
		`transport: plain stdout line without newline`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s:\n%s", want, logs)
		}
	}
	// RawOutput sees every line, with the credential masked.
	if len(raw) != len(fakeTransportOutput(""))+1 {
		t.Fatalf("raw lines = %d: %q", len(raw), raw)
	}
	for _, l := range raw {
		if strings.Contains(l, "tok-secret-123") {
			t.Fatalf("raw line holds the credential: %q", l)
		}
	}
}

func TestTransportOutputRawAtDebug(t *testing.T) {
	logs, _ := runFake(t, slog.LevelDebug)
	if n := strings.Count(logs, `"event":"agentd_transport_output"`); n != len(fakeTransportOutput(""))+1 {
		t.Fatalf("debug raw events = %d, want every line:\n%s", n, logs)
	}
	if !strings.Contains(logs, "panic: something odd happened in cloudflared") {
		t.Fatal("an unparsed line was not kept verbatim at debug")
	}
	if strings.Contains(logs, "tok-secret-123") {
		t.Fatal("debug log holds the credential")
	}
}

func TestScrub(t *testing.T) {
	for in, want := range map[string]string{
		"cloudflared version 2026.11.1":                    "transport version 2026.11.1",
		"Cloudflare Tunnel connector":                      "connector transport connector",
		"see https://developers.cloudflare.com/x?y=1 now":  "see https://[connector network host] now",
		"dial region2.v2.argotunnel.com:7844 failed":       "dial [connector network host] failed",
		"Copyright Cloudflare, Inc.":                       "Copyright connector network",
		"CLOUDFLARE argotunnel cftunnel":                   "connector network connector network connector network",
		"edge 198.41.200.13 location sjc01, protocol quic": "edge 198.41.200.13 location sjc01, protocol quic",
	} {
		if got := Scrub(in); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseTransportLineTextFormat(t *testing.T) {
	l := parseTransportLine("2026-11-17T15:11:02Z INF Registered tunnel connection connIndex=2 location=fra08 protocol=http2")
	if l.kind != lineConnected || l.connIndex != 2 || l.location != "fra08" || l.protocol != "http2" || l.level != slog.LevelInfo {
		t.Fatalf("parsed %+v", l)
	}
	l = parseTransportLine("2026-11-17T15:11:02Z ERR Serve tunnel error error=\"x\" connIndex=1")
	if l.kind != lineDisconnected || l.connIndex != 1 || l.level != slog.LevelError {
		t.Fatalf("parsed %+v", l)
	}
	l = parseTransportLine(`{"level":"info","message":"Registered tunnel connection","location":"evil.cloudflare.com"}`)
	if l.location != "" {
		t.Fatalf("a location with the upstream name passed: %+v", l)
	}
}

func TestLineWriterSplitsAndCaps(t *testing.T) {
	var got []string
	w := newLineWriter(func(s string) { got = append(got, s) })
	_, _ = w.Write([]byte("a\nb"))
	_, _ = w.Write([]byte("c\n\nd"))
	w.Flush()
	if !slices.Equal(got, []string{"a", "bc", "", "d"}) {
		t.Fatalf("lines = %q", got)
	}
	got = nil
	_, _ = w.Write(bytes.Repeat([]byte("x"), maxLineBytes*2+5))
	w.Flush()
	if len(got) != 3 || len(got[0]) != maxLineBytes || len(got[2]) != 5 {
		t.Fatalf("long line pieces = %d", len(got))
	}
}

func TestResolveOrder(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(dir, "verifyx-agentd")
	sibling := filepath.Join(dir, bundledFileName(runtime.GOOS))
	orig := executable
	t.Cleanup(func() { executable = orig })
	executable = func() (string, error) { return agent, nil }
	t.Setenv(EnvTransport, "")
	t.Setenv(envTransportLegacy, "")
	t.Setenv("PATH", t.TempDir())

	if b := Resolve("", ""); b.Source != SourceFallback || b.Path != upstreamName {
		t.Fatalf("nothing installed: %+v", b)
	}
	t.Setenv(envTransportLegacy, "/opt/legacy")
	if b := Resolve("", ""); b.Source != SourceLegacy || b.Path != "/opt/legacy" || !LegacySettingInUse() {
		t.Fatalf("legacy variable: %+v", b)
	}
	if err := os.WriteFile(sibling, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if b := Resolve("", "/opt/legacy-flag"); b.Source != SourceBundled || b.Path != sibling {
		t.Fatalf("bundled copy must win over deprecated settings: %+v", b)
	}
	t.Setenv(EnvTransport, "/opt/env")
	if b := Resolve("", ""); b.Source != SourceEnvironment || b.Path != "/opt/env" {
		t.Fatalf("environment: %+v", b)
	}
	if b := Resolve("/opt/flag", ""); b.Source != SourceFlag || b.Path != "/opt/flag" {
		t.Fatalf("flag: %+v", b)
	}
	if ResolveBinary("/x") != "/x" {
		t.Fatal("ResolveBinary ignores an explicit path")
	}
}

func TestVersionErrorNamesNoBinary(t *testing.T) {
	_, err := Version(context.Background(), filepath.Join(t.TempDir(), "cloudflared-missing"))
	if err == nil || strings.Contains(strings.ToLower(err.Error()), "cloudflare") || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v", err)
	}
}
