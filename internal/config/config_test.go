package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPublicReadsOnlyPublicFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Save(path, &State{
		ConnectorID:  "conn_abc",
		TunnelToken:  "FAKE-TUNNEL-TOKEN",
		AgentToken:   "FAKE-AGENT-TOKEN",
		ControlPlane: "https://api.verify.example",
	}); err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublic(path)
	if err != nil {
		t.Fatal(err)
	}
	if pub.ConnectorID != "conn_abc" || pub.ControlPlane != "https://api.verify.example" {
		t.Fatalf("public = %+v", pub)
	}
}

func TestLoadPublicErrorsNeverEchoContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"tunnel_token":"FAKE-TUNNEL-TOKEN",`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadPublic(path)
	if err == nil || strings.Contains(err.Error(), "FAKE") {
		t.Fatalf("err = %v", err)
	}
	if _, err := LoadPublic(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file loaded")
	}
}
