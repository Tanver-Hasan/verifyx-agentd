package localfile

import (
	"os"
	"path/filepath"
	"runtime"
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
