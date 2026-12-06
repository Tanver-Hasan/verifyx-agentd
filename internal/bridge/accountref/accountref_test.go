package accountref

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const workedVectorRef = "Ba2bK7s6zE_SmmQTUMlrSLtRZatMscwsmuO8do0VSfY"

func vectorKey(t *testing.T) *Key {
	t.Helper()
	raw := make([]byte, KeySize)
	for i := range raw {
		raw[i] = byte(i)
	}
	k, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestWorkedVector(t *testing.T) {
	k := vectorKey(t)
	if got := k.Ref("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1"); got != workedVectorRef {
		t.Fatalf("ref = %q, want %q", got, workedVectorRef)
	}
	// The canonical form is lower case: an upper-case entryUUID gives the
	// same reference once canonicalised.
	if got := k.Ref(Canonical("A1A1A1A1-A1A1-A1A1-A1A1-A1A1A1A1A1A1")); got != workedVectorRef {
		t.Fatalf("upper-case id = %q", got)
	}
	if k.Ref("b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1") == workedVectorRef {
		t.Fatal("two ids gave one reference")
	}
	if k.Ref("") != "" || (*Key)(nil).Ref("x") != "" {
		t.Fatal("no id or no key must give no reference")
	}
	if _, err := New(make([]byte, 31)); err == nil {
		t.Fatal("31-byte key accepted")
	}
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7":  "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7",
		"0E1F2A3B-4C5D-6E7F-8091-A2B3C4D5E6F7":  "0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7",
		"":                                      "",
		"0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7":      "",
		"{0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f}": "",
		"0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6fg":  "",
		"0e1f2a3b_4c5d-6e7f-8091-a2b3c4d5e6f7":  "",
	} {
		if got := Canonical(in); got != want {
			t.Fatalf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}

// A key survives a restart: loading the file again gives the same
// references; a second agent's key gives different ones.
func TestPersistenceAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if _, err := Load(path); !errors.Is(err, ErrNoKey) {
		t.Fatalf("missing file: %v", err)
	}
	if exists, err := Stat(path); exists || err != nil {
		t.Fatalf("Stat missing: %v %v", exists, err)
	}
	first, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	id := "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1"
	again, err := LoadOrCreate(path)
	if err != nil || again.Ref(id) != first.Ref(id) {
		t.Fatalf("reload: %v", err)
	}
	loaded, err := Load(path)
	if err != nil || loaded.Ref(id) != first.Ref(id) {
		t.Fatalf("load: %v", err)
	}
	other, err := LoadOrCreate(filepath.Join(t.TempDir(), FileName))
	if err != nil || other.Ref(id) == first.Ref(id) {
		t.Fatalf("another key gave the same reference: %v", err)
	}
	if exists, err := Stat(path); !exists || err != nil {
		t.Fatalf("Stat: %v %v", exists, err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"version": 1`) {
		t.Fatalf("file = %s", raw)
	}
}

func TestPermissionsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("accountref_windows_test.go")
	}
	path := filepath.Join(t.TempDir(), FileName)
	if _, err := LoadOrCreate(path); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", fi.Mode().Perm())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("group/world-readable key file accepted")
	}
	// LoadOrCreate refuses too and never replaces (or repairs) the file.
	if _, err := LoadOrCreate(path); err == nil {
		t.Fatal("LoadOrCreate accepted a too-open key file")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Fatalf("file was repaired: %o", fi.Mode().Perm())
	}
	if exists, err := Stat(path); !exists || err == nil {
		t.Fatalf("Stat: %v %v", exists, err)
	}
}

func TestMalformedFilesRefused(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{
		"notjson":  "not json",
		"version2": `{"version":2,"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","created_at":"2026-01-01T00:00:00Z"}`,
		"short":    `{"version":1,"key":"AAEC","created_at":"2026-01-01T00:00:00Z"}`,
		"extra":    `{"version":1,"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","created_at":"2026-01-01T00:00:00Z","x":1}`,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || errors.Is(err, ErrNoKey) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The well-formed document with the vector key gives the worked vector.
	p := filepath.Join(dir, "good")
	if err := os.WriteFile(p, []byte(`{"version":1,"key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","created_at":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return // os.WriteFile inherits the folder's DACL; covered by the Windows test
	}
	k, err := Load(p)
	if err != nil || k.Ref("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1") != workedVectorRef {
		t.Fatalf("vector file: %v", err)
	}
}

// TestLoadOrCreateConcurrentFirstStarts: starts racing on a missing key file
// all end up with the key the file holds, so references do not change on
// the next start.
func TestLoadOrCreateConcurrentFirstStarts(t *testing.T) {
	const id = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1"
	for round := range 20 {
		path := filepath.Join(t.TempDir(), FileName)
		const n = 8
		refs := make([]string, n)
		errs := make([]error, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				k, err := LoadOrCreate(path)
				errs[i] = err
				if err == nil {
					refs[i] = k.Ref(id)
				}
			})
		}
		close(start)
		wg.Wait()
		stored, err := Load(path)
		if err != nil {
			t.Fatalf("round %d: load: %v", round, err)
		}
		for i := range n {
			if errs[i] != nil {
				t.Fatalf("round %d: start %d: %v", round, i, errs[i])
			}
			if refs[i] != stored.Ref(id) {
				t.Fatalf("round %d: start %d kept a key the file does not hold", round, i)
			}
		}
		entries, _ := os.ReadDir(filepath.Dir(path))
		if len(entries) != 1 {
			t.Fatalf("round %d: files left: %v", round, entries)
		}
	}
}
