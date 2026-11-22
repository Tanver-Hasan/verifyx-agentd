package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

func TestDoctorShowsTheRunningAgentsSkew(t *testing.T) {
	now := time.Now()
	srv := issuer(t, func() time.Time { return now })
	stateDir := t.TempDir()
	opts := Options{SkipEgress: true, ControlPlane: srv.URL, HTTPClient: srv.Client(), StateDir: stateDir, Now: func() time.Time { return now }}

	// No running agent: only the doctor's own measurement.
	clock := byName(Run(context.Background(), opts))["clock_skew"]
	if strings.Contains(clock.Detail, "running agent") {
		t.Fatalf("no agent, yet: %s", clock.Detail)
	}

	reg := status.New(status.Config{Version: "1"})
	reg.ClockSkew(-7 * time.Second)
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := statusapi.NewServer(ln, stateDir, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.Serve(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	clock = byName(Run(context.Background(), opts))["clock_skew"]
	if !strings.Contains(clock.Detail, "local clock is") || !strings.Contains(clock.Detail, "the running agent measured its clock 7s behind the control plane") {
		t.Fatalf("clock = %s", clock.Detail)
	}
}
