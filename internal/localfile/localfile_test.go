package localfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
