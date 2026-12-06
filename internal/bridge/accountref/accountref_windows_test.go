//go:build windows

package accountref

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
// is on Unix), never repaired, with the icacls command that fixes it.
func TestKeyFileACLOnWindows(t *testing.T) {
	dir := t.TempDir()
	localfiletest.UsersCanRead(t, dir)
	path := filepath.Join(dir, FileName)
	k, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := localfile.CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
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
	for _, load := range []func(string) (*Key, error){Load, LoadOrCreate} {
		if _, err := load(wide); !errors.Is(err, localfile.ErrNotOwnerOnly) || !strings.Contains(err.Error(), "icacls") {
			t.Fatalf("Users-readable key loaded: %v", err)
		}
	}
	if exists, err := Stat(wide); !exists || !errors.Is(err, localfile.ErrNotOwnerOnly) {
		t.Fatalf("Stat: %v %v", exists, err)
	}
	if again, err := Load(path); err != nil || again.Ref("x") != k.Ref("x") {
		t.Fatalf("reload: %v", err)
	}
}
