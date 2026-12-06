//go:build windows

package localfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// On Windows the mode bits only set read-only, so a file is protected by
// its DACL. Files are created with a protected DACL (no inherited entries)
// that grants full control to SYSTEM, BUILTIN\Administrators and the
// account the agent runs as, and that account is made the owner. The
// security descriptor is passed to CreateFileW, so the file never exists
// with a wider DACL; the rename that replaces the target keeps it, because
// NTFS keeps a file's security descriptor when it is renamed within a
// volume, and a protected DACL does not pick up the directory's entries.
//
// The calls go through advapi32 lazy procs from the standard syscall
// package (no golang.org/x/sys). Struct layouts follow winnt.h.

var (
	advapi32                         = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSDToSD          = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetNamedSecurityInfoW        = advapi32.NewProc("GetNamedSecurityInfoW")
	procGetSecurityDescriptorControl = advapi32.NewProc("GetSecurityDescriptorControl")
	procGetAce                       = advapi32.NewProc("GetAce")
)

const (
	sddlRevision1            = 1          // SDDL_REVISION_1
	seFileObject             = 1          // SE_FILE_OBJECT
	ownerSecurityInformation = 0x00000001 // OWNER_SECURITY_INFORMATION
	daclSecurityInformation  = 0x00000004 // DACL_SECURITY_INFORMATION
	seDACLProtected          = 0x1000     // SE_DACL_PROTECTED
	inheritOnlyACE           = 0x08       // INHERIT_ONLY_ACE
	inheritedACE             = 0x10       // INHERITED_ACE
	fileAllAccess            = 0x001F01FF // FILE_ALL_ACCESS

	aceAccessAllowed                = 0x00
	aceAccessDenied                 = 0x01
	aceAccessDeniedObject           = 0x06
	aceAccessAllowedCallback        = 0x09
	aceAccessDeniedCallback         = 0x0A
	aceAccessDeniedCallbackObject   = 0x0C
	sidLocalSystem                  = "S-1-5-18"
	sidBuiltinAdministrators        = "S-1-5-32-544"
	sidOwnerRights                  = "S-1-3-4"
	accessMaskReadWriteOrControlACL = 0x00000001 | // FILE_READ_DATA
		0x00000002 | // FILE_WRITE_DATA
		0x00000004 | // FILE_APPEND_DATA
		0x00040000 | // WRITE_DAC
		0x00080000 | // WRITE_OWNER
		0x10000000 | // GENERIC_ALL
		0x40000000 | // GENERIC_WRITE
		0x80000000 // GENERIC_READ
)

// acl is the ACL header.
type acl struct {
	AclRevision byte
	Sbz1        byte
	AclSize     uint16
	AceCount    uint16
	Sbz2        uint16
}

// aceHeader is ACE_HEADER.
type aceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
}

// accessAce is ACCESS_ALLOWED_ACE / ACCESS_DENIED_ACE (and their callback
// forms, which share the layout up to the SID). The SID starts at SidStart.
type accessAce struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

// aceInfo is one DACL entry as read back.
type aceInfo struct {
	Type  byte
	Flags byte
	Mask  uint32
	SID   string
}

// fileSecurity is a file's owner and DACL.
type fileSecurity struct {
	Owner     string
	Protected bool
	NullDACL  bool
	ACEs      []aceInfo
}

func currentUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String()
}

// ownerOnlySDDL is the security descriptor every agent secret file gets:
// owner the current account, and a protected DACL with full control for
// SYSTEM, Administrators and the current account (once, when that is SYSTEM).
func ownerOnlySDDL(user string) string {
	s := "O:" + user + "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	if user != sidLocalSystem {
		s += "(A;;FA;;;" + user + ")"
	}
	return s
}

// createOwnerOnly creates path (which must not exist) for writing, with the
// owner-only security descriptor applied at creation.
func createOwnerOnly(path string) (*os.File, error) {
	user, err := currentUserSID()
	if err != nil {
		return nil, fmt.Errorf("current account: %w", err)
	}
	sddl, err := syscall.UTF16PtrFromString(ownerOnlySDDL(user))
	if err != nil {
		return nil, err
	}
	var sd unsafe.Pointer
	if r, _, e := procConvertStringSDToSD.Call(uintptr(unsafe.Pointer(sddl)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return nil, fmt.Errorf("security descriptor: %w", e)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(sd))) }()
	sa := syscall.SecurityAttributes{SecurityDescriptor: uintptr(sd)}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// readSecurity reads a file's owner and DACL.
func readSecurity(path string) (*fileSecurity, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var owner *syscall.SID
	var dacl *acl
	var sd unsafe.Pointer
	r, _, _ := procGetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(name)), seFileObject,
		ownerSecurityInformation|daclSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(sd))) }()
	out := &fileSecurity{}
	if owner != nil {
		out.Owner, _ = owner.String()
	}
	var control uint16
	var revision uint32
	if r, _, e := procGetSecurityDescriptorControl.Call(uintptr(sd), uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&revision))); r == 0 {
		return nil, fmt.Errorf("security descriptor control: %w", e)
	}
	out.Protected = control&seDACLProtected != 0
	if dacl == nil {
		out.NullDACL = true
		return out, nil
	}
	for i := range uint32(dacl.AceCount) {
		var hdr *aceHeader
		if r, _, e := procGetAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&hdr))); r == 0 {
			return nil, fmt.Errorf("access entry %d: %w", i, e)
		}
		a := aceInfo{Type: hdr.AceType, Flags: hdr.AceFlags}
		switch a.Type {
		case aceAccessAllowed, aceAccessDenied, aceAccessAllowedCallback, aceAccessDeniedCallback:
			entry := (*accessAce)(unsafe.Pointer(hdr))
			a.Mask = entry.Mask
			a.SID, _ = (*syscall.SID)(unsafe.Pointer(&entry.SidStart)).String()
		}
		out.ACEs = append(out.ACEs, a)
	}
	return out, nil
}

func accountName(sid string) string {
	s, err := syscall.StringToSid(sid)
	if err != nil {
		return sid
	}
	account, domain, _, err := s.LookupAccount("")
	switch {
	case err != nil:
		return sid
	case domain == "":
		return account
	default:
		return domain + `\` + account
	}
}

func inspect(path string) (Access, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Access{}, nil
	}
	if err != nil {
		return Access{}, err
	}
	if !fi.Mode().IsRegular() {
		return Access{}, errors.New(fi.Name() + " is not a regular file")
	}
	sec, err := readSecurity(path)
	if err != nil {
		return Access{}, fmt.Errorf("%s: read access list: %w", fi.Name(), err)
	}
	user, err := currentUserSID()
	if err != nil {
		return Access{}, fmt.Errorf("current account: %w", err)
	}
	trusted := map[string]bool{sidLocalSystem: true, sidBuiltinAdministrators: true, sidOwnerRights: true, user: true}
	if sec.Owner != "" {
		trusted[sec.Owner] = true
	}
	acc := Access{Exists: true}
	var removeSIDs []string
	seen := map[string]bool{}
	other := func(label, sid string) {
		if seen[label] {
			return
		}
		seen[label] = true
		acc.Others = append(acc.Others, label)
		if sid != "" {
			removeSIDs = append(removeSIDs, sid)
		}
	}
	if sec.NullDACL {
		other("everyone (the file has no access list)", "")
	}
	for _, a := range sec.ACEs {
		if a.Flags&inheritOnlyACE != 0 {
			continue // applies to children only, not to this file
		}
		switch a.Type {
		case aceAccessDenied, aceAccessDeniedObject, aceAccessDeniedCallback, aceAccessDeniedCallbackObject:
			continue
		case aceAccessAllowed, aceAccessAllowedCallback:
			if a.Mask&accessMaskReadWriteOrControlACL != 0 && !trusted[a.SID] {
				other(accountName(a.SID), a.SID)
			}
		default:
			other(fmt.Sprintf("an access entry of type %d", a.Type), "")
		}
	}
	acc.OwnerOnly = len(acc.Others) == 0
	if sec.Owner != "" {
		acc.Detail = "owner " + accountName(sec.Owner) + "; "
	}
	if acc.OwnerOnly {
		acc.Detail += "only SYSTEM, Administrators and the owner can read or change it"
		if !sec.Protected {
			acc.Detail += " (the access list still inherits from the folder)"
		}
	} else {
		acc.Detail += "also readable or writable by " + strings.Join(acc.Others, ", ")
	}
	fix := fmt.Sprintf(`icacls "%s" /inheritance:r /grant:r *%s:F *%s:F *%s:F`, path, sidLocalSystem, sidBuiltinAdministrators, user)
	for _, sid := range removeSIDs {
		if sid != user {
			fix += " /remove *" + sid
		}
	}
	acc.Fix = fix
	return acc, nil
}

// placeNoReplace moves tmp to path with MoveFileW, which fails with
// ERROR_ALREADY_EXISTS (fs.ErrExist) when path exists. The security
// descriptor moves with the file, as for the rename in WriteOwnerOnly.
func placeNoReplace(tmp, path string) error {
	from, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := syscall.MoveFile(from, to); err != nil {
		return &os.LinkError{Op: "move", Old: tmp, New: path, Err: err}
	}
	return nil
}

// openRead opens path read-only with every share mode, so a rename that
// still holds the file's DELETE handle does not make it fail.
func openRead(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
