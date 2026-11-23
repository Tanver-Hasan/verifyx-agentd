//go:build windows

package credkey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile/localfiletest"
)

// In a folder BUILTIN\Users can read, a new key is still owner-only, and a
// key file whose DACL lets Users read it is refused on load (as a 0644 key
// is on Unix), with the icacls command that fixes it.
func TestKeyFileACLOnWindows(t *testing.T) {
	dir := t.TempDir()
	localfiletest.UsersCanRead(t, dir)
	path := filepath.Join(dir, FileName)
	if _, err := LoadOrCreate(path, Options{}); err != nil {
		t.Fatal(err)
	}
	if exists, err := Stat(path); !exists || err != nil {
		t.Fatalf("new key: %v %v", exists, err)
	}
	if _, err := Load(path, Options{}); err != nil {
		t.Fatal(err)
	}

	// A copy made without the helper inherits the folder's Users entry.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wide := filepath.Join(dir, "copy", FileName)
	if err := os.MkdirAll(filepath.Dir(wide), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wide, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(wide, Options{})
	if !errors.Is(err, localfile.ErrNotOwnerOnly) || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("Users-readable key loaded: %v", err)
	}
	if exists, err := Stat(wide); !exists || !errors.Is(err, localfile.ErrNotOwnerOnly) {
		t.Fatalf("Stat: %v %v", exists, err)
	}
	// Rotation rewrites through the helper: the new file is owner-only.
	if _, err := Rotate(path, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := localfile.CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
}
