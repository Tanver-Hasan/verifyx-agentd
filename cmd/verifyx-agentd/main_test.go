package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
)

const testToken = "eyJhIjoidGVzdC10dW5uZWwtdG9rZW4ifQ"

func TestResolveTokenFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(testToken+" \r\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveToken("", path, strings.NewReader("ignored"))
	if err != nil || got != testToken {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestResolveTokenFromStdin(t *testing.T) {
	got, err := resolveToken("", "-", strings.NewReader(testToken+"\n"))
	if err != nil || got != testToken {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestResolveTokenFlagStillWorks(t *testing.T) {
	got, err := resolveToken(testToken, "", strings.NewReader(""))
	if err != nil || got != testToken {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestResolveTokenRejections(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		flag, file, stdin string
	}{
		"both set":        {flag: testToken, file: "-", stdin: testToken},
		"empty file":      {file: empty},
		"empty stdin":     {file: "-", stdin: "\n"},
		"neither set":     {},
		"missing file":    {file: filepath.Join(t.TempDir(), "nope")},
		"oversized stdin": {file: "-", stdin: strings.Repeat("a", maxTokenFileBytes+1)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := resolveToken(tc.flag, tc.file, strings.NewReader(tc.stdin))
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), testToken) {
				t.Fatal("error message echoes the token")
			}
		})
	}
}

func TestDoctorJSONFailureIsNonZero(t *testing.T) {
	failing := []doctor.Report{{Name: "tcp_7844", OK: true}, {Name: "udp_7844", OK: false, Detail: "blocked"}}
	var out bytes.Buffer
	if err := writeDoctorReport(&out, failing, true, false); !errors.Is(err, errDoctorFailed) {
		t.Fatalf("json mode with a failed check returned %v", err)
	}
	var doc struct {
		OK     bool            `json:"ok"`
		Checks []doctor.Report `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.OK || len(doc.Checks) != 2 {
		t.Fatalf("json report = %s (%v)", out.String(), err)
	}
	out.Reset()
	if err := writeDoctorReport(&out, failing, false, false); !errors.Is(err, errDoctorFailed) {
		t.Fatalf("text mode with a failed check returned %v", err)
	}
	passing := []doctor.Report{{Name: "tcp_7844", OK: true}}
	for _, asJSON := range []bool{true, false} {
		if err := writeDoctorReport(&bytes.Buffer{}, passing, asJSON, false); err != nil {
			t.Fatalf("json=%v: passing checks returned %v", asJSON, err)
		}
	}
}

// supervisorUntilCancelled behaves like supervisor.Run on a stop.
func supervisorUntilCancelled(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestRunServicesRequestedStopExitsCleanAndWaitsForBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var bridgeFinished atomic.Bool
	bridge := func(ctx context.Context) error {
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond) // graceful shutdown work
		bridgeFinished.Store(true)
		return nil
	}
	time.AfterFunc(20*time.Millisecond, cancel)
	if err := runServices(ctx, supervisorUntilCancelled, bridge, 5*time.Second); err != nil {
		t.Fatalf("requested stop returned %v, want nil (exit 0)", err)
	}
	if !bridgeFinished.Load() {
		t.Fatal("run returned before the bridge finished shutting down")
	}
}

func TestRunServicesRequestedStopWithoutBridgeExitsClean(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runServices(ctx, supervisorUntilCancelled, nil, time.Second); err != nil {
		t.Fatalf("requested stop returned %v, want nil (exit 0)", err)
	}
}

func TestRunServicesBridgeFailureIsAnError(t *testing.T) {
	boom := errors.New("listen: address in use")
	var supervisorStopped atomic.Bool
	supervise := func(ctx context.Context) error {
		<-ctx.Done()
		supervisorStopped.Store(true)
		return ctx.Err()
	}
	err := runServices(context.Background(), supervise, func(context.Context) error { return boom }, time.Second)
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want the bridge error", err)
	}
	if !supervisorStopped.Load() {
		t.Fatal("supervisor kept running after the bridge failed")
	}
}

func TestRunServicesStuckBridgeIsBounded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	err := runServices(ctx, supervisorUntilCancelled, func(context.Context) error {
		<-release
		return nil
	}, 100*time.Millisecond)
	if err == nil {
		t.Fatal("a bridge that never stops must not look like a clean exit")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("shutdown wait was not bounded")
	}
}

func TestRunServicesSupervisorFailureIsAnError(t *testing.T) {
	boom := errors.New("cloudflared not found")
	err := runServices(context.Background(), func(context.Context) error { return boom }, nil, time.Second)
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}
