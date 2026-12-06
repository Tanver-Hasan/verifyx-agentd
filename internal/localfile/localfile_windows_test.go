//go:build windows

package localfile

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile/localfiletest"
)

const sidBuiltinUsers = "S-1-5-32-545"

// A secret written into a folder whose access list lets BUILTIN\Users read
// (and is inherited by new files) must still be owner-only: a protected
// DACL with exactly SYSTEM, Administrators and the current account, owned
// by the current account. Replacing the file keeps that.
func TestWriteOwnerOnlyProtectedDACLUnderReadableFolder(t *testing.T) {
	dir := t.TempDir()
	localfiletest.UsersCanRead(t, dir)
	me := localfiletest.CurrentUserSID(t)

	// The fixture is what it claims: a plain file there is readable by Users.
	plain := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if sec, err := readSecurity(plain); err != nil || !hasSID(sec, sidBuiltinUsers) {
		t.Fatalf("fixture: plain file should inherit Users read: %+v %v", sec, err)
	}

	path := filepath.Join(dir, "bridge-hpke.key")
	for _, content := range []string{"one", "two"} { // create, then replace
		if err := WriteOwnerOnly(path, []byte(content)); err != nil {
			t.Fatal(err)
		}
		sec, err := readSecurity(path)
		if err != nil {
			t.Fatal(err)
		}
		if !sec.Protected {
			t.Fatalf("%s: DACL is not protected", content)
		}
		var sids []string
		for _, a := range sec.ACEs {
			if a.Type != aceAccessAllowed || a.Mask != fileAllAccess || a.Flags&inheritedACE != 0 {
				t.Fatalf("%s: unexpected entry %+v", content, a)
			}
			sids = append(sids, a.SID)
		}
		want := []string{sidLocalSystem, sidBuiltinAdministrators, me}
		sort.Strings(sids)
		sort.Strings(want)
		if strings.Join(sids, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: DACL entries %v, want exactly %v", content, sids, want)
		}
		if sec.Owner != me {
			t.Fatalf("%s: owner %s, want %s", content, sec.Owner, me)
		}
		if err := CheckOwnerOnly(path); err != nil {
			t.Fatalf("%s: %v", content, err)
		}
	}
	if got, _ := os.ReadFile(path); string(got) != "two" {
		t.Fatalf("content %q", got)
	}
}

func TestCheckOwnerOnlyRefusesInheritedUsersRead(t *testing.T) {
	dir := t.TempDir()
	localfiletest.UsersCanRead(t, dir)
	plain := filepath.Join(dir, "state.json")
	if err := os.WriteFile(plain, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := CheckOwnerOnly(plain)
	if !errors.Is(err, ErrNotOwnerOnly) {
		t.Fatalf("err = %v, want ErrNotOwnerOnly", err)
	}
	for _, want := range []string{"Users", "icacls", "/inheritance:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "/remove *" + sidBuiltinUsers} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q lacks %q", err, want)
		}
	}
	acc, err := Inspect(plain)
	if err != nil || !acc.Exists || acc.OwnerOnly || len(acc.Others) != 1 {
		t.Fatalf("inspect: %+v %v", acc, err)
	}
	if acc, err := Inspect(filepath.Join(dir, "missing")); err != nil || acc.Exists {
		t.Fatalf("missing: %+v %v", acc, err)
	}
}

// Entries for SYSTEM, Administrators and the owner do not count, nor does a
// deny entry. (Windows drops inherit-only entries from a file's DACL, so
// that case cannot be built here.)
func TestCheckOwnerOnlyIgnoresTrustedAndDeny(t *testing.T) {
	dir := t.TempDir()
	me := localfiletest.CurrentUserSID(t)
	path := filepath.Join(dir, "x")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	localfiletest.SetDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me+")(D;;FA;;;BU)")
	if err := CheckOwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	localfiletest.SetDACL(t, path, "D:P(A;;FA;;;"+me+")(A;;FR;;;WD)")
	if err := CheckOwnerOnly(path); !errors.Is(err, ErrNotOwnerOnly) || !strings.Contains(err.Error(), "S-1-1-0") {
		t.Fatalf("Everyone read: %v", err)
	}
}

func hasSID(sec *fileSecurity, sid string) bool {
	for _, a := range sec.ACEs {
		if a.SID == sid {
			return true
		}
	}
	return false
}

// OpenRead must succeed while another handle with DELETE access is open on
// the file, as MoveFileW's is for a moment after CreateOwnerOnly puts the
// file in place; os.Open fails then with ERROR_SHARING_VIOLATION.
func TestOpenReadSharesDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := CreateOwnerOnly(path, []byte("content")); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	const deleteAccess = 0x00010000 // DELETE
	h, err := syscall.CreateFile(name, deleteAccess,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.CloseHandle(h) }()

	if f, err := os.Open(path); err == nil {
		_ = f.Close()
		t.Log("os.Open shares delete on this Go version")
	} else if !errors.Is(err, syscall.Errno(32)) { // ERROR_SHARING_VIOLATION
		t.Fatalf("os.Open: %v", err)
	}
	f, err := OpenRead(path)
	if err != nil {
		t.Fatalf("OpenRead with a DELETE handle open: %v", err)
	}
	defer f.Close()
	buf := make([]byte, 16)
	n, err := f.Read(buf)
	if err != nil || string(buf[:n]) != "content" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}
