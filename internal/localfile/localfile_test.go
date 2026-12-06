package localfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestWriteOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "x.token")
	if err := WriteOwnerOnly(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteOwnerOnly(path, []byte("two")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "two" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary file left behind")
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", info.Mode().Perm())
		}
	}
}

func TestCheckOwnerOnlyUnixMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses the DACL (localfile_windows_test.go)")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := WriteOwnerOnly(path, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	err := CheckOwnerOnly(path)
	if !errors.Is(err, ErrNotOwnerOnly) || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("0640: %v", err)
	}
	if err := CheckOwnerOnly(path + ".missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestCreateOwnerOnlyIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "x.key")
	if err := CreateOwnerOnly(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := CreateOwnerOnly(path, []byte("two")); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "one" {
		t.Fatalf("got %q %v", got, err)
	}
	if err := CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v", entries)
	}
}

func TestCreateOwnerOnlyConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.key")
	const n = 16
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = CreateOwnerOnly(path, []byte{byte('a' + i)})
		})
	}
	close(start)
	wg.Wait()
	won := -1
	for i, err := range errs {
		switch {
		case err == nil && won >= 0:
			t.Fatalf("creates %d and %d both succeeded", won, i)
		case err == nil:
			won = i
		case !errors.Is(err, fs.ErrExist):
			t.Fatalf("create %d: %v", i, err)
		}
	}
	got, err := os.ReadFile(path)
	if won < 0 || err != nil || string(got) != string([]byte{byte('a' + won)}) {
		t.Fatalf("winner %d, file %q %v", won, got, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}
