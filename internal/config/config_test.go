package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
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

func TestSaveIsOwnerOnlyAndLoadRefusesWiderAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "state.json")
	st := &State{ConnectorID: "conn_abc", TunnelToken: "FAKE-T", AgentToken: "FAKE-A", ControlPlane: "https://api.verify.example"}
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	if err := localfile.CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path); err != nil || *got != *st {
		t.Fatalf("load: %+v %v", got, err)
	}
	if runtime.GOOS == "windows" {
		return // config_windows_test.go covers the DACL
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, localfile.ErrNotOwnerOnly) {
		t.Fatalf("world-readable state loaded: %v", err)
	}
}
