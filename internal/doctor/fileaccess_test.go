package doctor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
)

// Each secret file in the state directory that exists gets a file_access
// report from its metadata; a missing one gets none.
func TestFileAccessReports(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "agent-state.json")
	for _, p := range []string{state, filepath.Join(dir, "status.token"), filepath.Join(dir, "bridge-account-ref.key")} {
		if err := localfile.WriteOwnerOnly(p, []byte("FAKE-SECRET-CONTENT")); err != nil {
			t.Fatal(err)
		}
	}
	m := byName(Run(context.Background(), Options{SkipEgress: true, StateDir: dir, StatePath: state}))
	for _, name := range []string{"file_access:agent-state.json", "file_access:status.token", "file_access:bridge-account-ref.key"} {
		if m[name].Status != StatusOK || m[name].Detail == "" {
			t.Fatalf("%s = %+v", name, m[name])
		}
	}
	for _, name := range []string{"file_access:bridge-hpke.key", "file_access:console.token", "file_access:state.json"} {
		if _, ok := m[name]; ok {
			t.Fatalf("missing file reported: %s", name)
		}
	}
	if runtime.GOOS == "windows" {
		return // fileaccess_windows_test.go
	}
	if err := os.Chmod(state, 0o644); err != nil {
		t.Fatal(err)
	}
	r := byName(Run(context.Background(), Options{SkipEgress: true, StateDir: dir, StatePath: state}))["file_access:agent-state.json"]
	if r.Status != StatusWarn || !strings.Contains(r.Hint, "chmod 600 '"+state+"'") || strings.Contains(r.Detail+r.Hint, "FAKE-SECRET") {
		t.Fatalf("0644 = %+v", r)
	}
}

// The bind password file the administrator supplies is checked too (its
// content is never read without secrets).
func TestFileAccessBindPasswordFile(t *testing.T) {
	srv := issuer(t, nil)
	path := bridgeConfig(t, srv, srv.Listener.Addr().String(), "")
	reports := Run(context.Background(), Options{SkipEgress: true, BridgeConfig: path, HTTPClient: srv.Client()})
	r := byName(reports)["file_access:bind_password_file"]
	if r.Status != StatusOK {
		t.Fatalf("bind password file = %+v", r)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(filepath.Join(filepath.Dir(path), "pw"), 0o644); err != nil {
		t.Fatal(err)
	}
	reports = Run(context.Background(), Options{SkipEgress: true, BridgeConfig: path, HTTPClient: srv.Client()})
	if r := byName(reports)["file_access:bind_password_file"]; r.Status != StatusWarn || !strings.Contains(r.Hint, "chmod 600") {
		t.Fatalf("0644 bind password file = %+v", r)
	}
}
