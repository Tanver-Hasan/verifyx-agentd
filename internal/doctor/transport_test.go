package doctor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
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
