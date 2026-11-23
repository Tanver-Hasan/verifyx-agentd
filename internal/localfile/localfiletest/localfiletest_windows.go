//go:build windows

package localfiletest

import (
	"syscall"
	"testing"
	"unsafe"
)

var (
	advapi32                      = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSDToSD       = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW     = advapi32.NewProc("SetNamedSecurityInfoW")
)

const (
	sddlRevision1             = 1          // SDDL_REVISION_1
	seFileObject              = 1          // SE_FILE_OBJECT
	daclSecurityInformation   = 0x00000004 // DACL_SECURITY_INFORMATION
	protectedDACLSecurityInfo = 0x80000000 // PROTECTED_DACL_SECURITY_INFORMATION
)

// CurrentUserSID is the SID of the account running the test.
func CurrentUserSID(t testing.TB) string {
	t.Helper()
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	s, err := tu.User.Sid.String()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// SetDACL replaces path's DACL with the one in sddl ("D:..."), protected
// from inheritance.
func SetDACL(t testing.TB, path, sddl string) {
	t.Helper()
	s, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	var sd unsafe.Pointer
	if r, _, e := procConvertStringSDToSD.Call(uintptr(unsafe.Pointer(s)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		t.Fatalf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %v", e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(sd))) }()
	var present, defaulted int32
	var dacl unsafe.Pointer
	if r, _, e := procGetSecurityDescriptorDacl.Call(uintptr(sd), uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		t.Fatalf("GetSecurityDescriptorDacl: %v", e)
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	if r, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(name)), seFileObject,
		daclSecurityInformation|protectedDACLSecurityInfo, 0, 0, uintptr(dacl), 0); r != 0 {
		t.Fatalf("SetNamedSecurityInfoW: %v", syscall.Errno(r))
	}
}

// UsersCanRead gives path (a folder or a file) an access list that
// BUILTIN\Users can read; a folder's entries are inherited by new files
// inside it, as in a shared folder.
func UsersCanRead(t testing.TB, path string) {
	t.Helper()
	me := CurrentUserSID(t)
	SetDACL(t, path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+me+")(A;OICI;FR;;;BU)")
}
