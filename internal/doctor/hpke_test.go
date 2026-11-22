package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
)

func TestHPKEKeyCheck(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	_ = os.WriteFile(pw, []byte("x"), 0o600)
	doc, _ := json.Marshal(map[string]any{"issuer": "https://i.example", "connector_id": "c",
		"ldap": map[string]any{"url": "ldaps://h", "bind_dn": "CN=a", "bind_password_file": pw, "base_dn": "DC=x"}})
	cfg, err := bridge.ParseConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now
	for _, secrets := range []bool{true, false} {
		if r := hpkeKeyCheck(Options{StateDir: dir, WithSecrets: secrets, Now: now}, cfg); r.Status != StatusWarn {
			t.Fatalf("secrets=%v no key: %+v", secrets, r)
		}
	}
	ring, err := credkey.LoadOrCreate(filepath.Join(dir, credkey.FileName), credkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r := hpkeKeyCheck(Options{StateDir: dir, WithSecrets: true, Now: now}, cfg); r.Status != StatusOK || !strings.Contains(r.Detail, ring.Current().KID) {
		t.Fatalf("with secrets: %+v", r)
	}
	if r := hpkeKeyCheck(Options{StateDir: dir, Now: now}, cfg); r.Status != StatusOK || strings.Contains(r.Detail, ring.Current().KID) || !strings.Contains(r.Detail, "not read") {
		t.Fatalf("without secrets: %+v", r)
	}
	// An unreadable key file is a failure with secrets (the bridge could
	// not open passwords); without secrets it is never opened at all.
	_ = os.WriteFile(filepath.Join(dir, credkey.FileName), []byte("not json"), 0o600)
	if r := hpkeKeyCheck(Options{StateDir: dir, WithSecrets: true, Now: now}, cfg); r.Status != StatusFail {
		t.Fatalf("corrupt key with secrets: %+v", r)
	}
	if r := hpkeKeyCheck(Options{StateDir: dir, Now: now}, cfg); r.Status != StatusOK {
		t.Fatalf("corrupt key without secrets was read: %+v", r)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(filepath.Join(dir, credkey.FileName), 0o644)
		if r := hpkeKeyCheck(Options{StateDir: dir, Now: now}, cfg); r.Status != StatusFail {
			t.Fatalf("world-readable key: %+v", r)
		}
	}
}
