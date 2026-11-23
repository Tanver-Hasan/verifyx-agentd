//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile/localfiletest"
)

// Under a folder BUILTIN\Users can read, Save still writes an owner-only
// state file, and Load refuses one that inherited the folder's Users entry.
func TestStateFileACLOnWindows(t *testing.T) {
	dir := t.TempDir()
	localfiletest.UsersCanRead(t, dir)
	path := filepath.Join(dir, "state.json")
	st := &State{ConnectorID: "conn_abc", TunnelToken: "FAKE-T", AgentToken: "FAKE-A", ControlPlane: "https://api.verify.example"}
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	wide := filepath.Join(dir, "wide.json")
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(wide, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(wide)
	if !errors.Is(err, localfile.ErrNotOwnerOnly) || !strings.Contains(err.Error(), "icacls") || strings.Contains(err.Error(), "FAKE") {
		t.Fatalf("Users-readable state loaded or error leaks: %v", err)
	}
}
