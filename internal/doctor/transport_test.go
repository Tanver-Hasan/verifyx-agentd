package doctor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

func TestEgressChecksAreNamedNeutrally(t *testing.T) {
	// Port 7844 on loopback: refused (or, rarely, open); either way the
	// name and the default text carry the label only.
	e := edge{label: "edge-1", host: "127.0.0.1"}
	for _, r := range []Report{finish(checkTCP(e)), finish(checkUDPAdvisory(e))} {
		if r.Name != "tunnel_tcp:edge-1" && r.Name != "tunnel_udp:edge-1" {
			t.Fatalf("name %q", r.Name)
		}
		if strings.Contains(r.Text(false), "127.0.0.1") {
			t.Fatalf("default text names the host: %q", r.Text(false))
		}
		if !strings.Contains(r.Text(true), "127.0.0.1:7844") || !strings.Contains(r.Detail, "127.0.0.1:7844") {
			t.Fatalf("verbose/JSON detail lacks the endpoint: %q", r.Detail)
		}
		if strings.Contains(strings.ToLower(r.Hint+r.Text(false)), "cloudflare") {
			t.Fatalf("upstream name in %+v", r)
		}
	}
	for _, e := range edges {
		if !strings.HasPrefix(e.label, "edge-") {
			t.Fatalf("label %q", e.label)
		}
	}
}

func TestTransportCheckMissingBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloudflared-not-here")
	r := finish(checkTransport(context.Background(), path, ""))
	if r.Name != "transport" || r.Status != StatusFail {
		t.Fatalf("report %+v", r)
	}
	text := strings.ToLower(r.Text(false) + " " + r.Hint)
	if strings.Contains(text, "cloudflare") || !strings.Contains(text, "--transport") {
		t.Fatalf("default text/hint: %q", text)
	}
	if !strings.Contains(r.Detail, path) || !strings.Contains(r.Detail, "not found") {
		t.Fatalf("detail %q", r.Detail)
	}
}

func TestVersionAtLeast(t *testing.T) {
	for have, want := range map[string]bool{"2026.11.1": true, "2025.7.0": true, "2025.6.9": false, "": false} {
		if versionAtLeast(have, MinTransportVersion) != want {
			t.Errorf("versionAtLeast(%q)", have)
		}
	}
}

// TestMain lets this test binary stand in for the transport: run with the
// single argument --version it prints a version line and exits.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("verifyx-transport version 2026.6.0 (built 2026-06-01)")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// The PATH fallback is the upstream binary name (source builds): its path is
// not repeated in the detail, as in the failure branch. Any other source
// keeps the path in the detail (JSON and --verbose).
func TestTransportCheckLeavesTheFallbackPathOut(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := finish(checkTransport(context.Background(), exe, supervisor.SourceFallback))
	if r.Status != StatusOK || strings.Contains(r.Detail, exe) || !strings.Contains(r.Detail, "2026.6.0") {
		t.Fatalf("fallback: %+v", r)
	}
	r = finish(checkTransport(context.Background(), exe, supervisor.SourceFlag))
	if r.Status != StatusOK || !strings.Contains(r.Detail, "; path "+exe) {
		t.Fatalf("flag: %+v", r)
	}
}

func TestEndpointsAndOnReport(t *testing.T) {
	eps := Endpoints()
	if len(eps) != len(edges) {
		t.Fatalf("%d endpoints", len(eps))
	}
	for i, e := range eps {
		if e.Label != edges[i].label || e.Host != edges[i].host || e.Port != "7844" {
			t.Fatalf("%+v", e)
		}
	}
	var seen []Report
	reports := Run(context.Background(), Options{SkipEgress: true, StateDir: t.TempDir(), OnReport: func(r Report) { seen = append(seen, r) }})
	if len(reports) == 0 || len(seen) != len(reports) {
		t.Fatalf("reported %d of %d", len(seen), len(reports))
	}
	for i := range reports {
		if seen[i].Name != reports[i].Name || seen[i].Status != reports[i].Status {
			t.Fatalf("order differs at %d: %+v vs %+v", i, seen[i], reports[i])
		}
	}
}
