// Package localfile writes and checks the agent's local secret files
// (state.json, bridge-hpke.key, bridge-account-ref.key, status.token,
// console.token) the same way everywhere: owner-only and atomic.
//
// On Unix "owner-only" is mode 0600. On Windows it is a protected DACL
// (nothing inherited from the folder) that grants full control to SYSTEM,
// BUILTIN\Administrators and the account the agent runs as, which is also
// made the file's owner: O:<sid>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<sid>).
// The descriptor is applied when the file is created, so a secret never
// exists with a wider access list, even inside a folder BUILTIN\Users can
// read.
package localfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// WriteOwnerOnly writes data to path atomically (a new owner-only temporary
// file, then a rename over path), creating the directory with mode 0700 if
// needed. The temporary file is created owner-only (see the package
// comment), so neither it nor the renamed file is ever readable by anyone
// else, whatever the directory allows.
func WriteOwnerOnly(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := createOwnerOnly(tmp)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return errors.New(filepath.Base(path) + ": write failed")
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

// CreateOwnerOnly writes data to path only if path does not exist yet, and
// returns an error wrapping fs.ErrExist (leaving path untouched) if it does.
// Like WriteOwnerOnly the content is written to an owner-only temporary file
// first (a name of its own, so concurrent callers never share one), which
// is then put in place without replacing anything: a hard link on Unix,
// MoveFileW (no MOVEFILE_REPLACE_EXISTING) on Windows. Of two concurrent
// callers exactly one succeeds, and a reader never sees a partly written
// file. Where the file system has no hard links the file is created
// directly with O_EXCL, which is still exclusive but can be read while it
// is being written.
func CreateOwnerOnly(path string, data []byte) error {
	base := filepath.Base(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("%s: %w", base, err)
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("%s: %w", base, err)
	}
	tmp := path + ".tmp-" + hex.EncodeToString(suffix[:])
	f, err := createOwnerOnly(tmp)
	if err != nil {
		return fmt.Errorf("%s: %w", base, err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return errors.New(base + ": write failed")
	}
	err = placeNoReplace(tmp, path)
	_ = os.Remove(tmp)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%s: %w", base, fs.ErrExist)
	case errors.Is(err, errNoHardLinks):
		return createDirect(path, data)
	default:
		return fmt.Errorf("%s: %w", base, err)
	}
}

// errNoHardLinks is returned by placeNoReplace when the file system cannot
// link (Unix only).
var errNoHardLinks = errors.New("hard links not supported")

// createDirect is CreateOwnerOnly's fallback: an exclusive create of path
// itself; a failed write removes it.
func createDirect(path string, data []byte) error {
	base := filepath.Base(path)
	f, err := createOwnerOnly(path)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s: %w", base, fs.ErrExist)
		}
		return fmt.Errorf("%s: %w", base, err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(path)
		return errors.New(base + ": write failed")
	}
	return nil
}

// Access describes who can use a file, from its metadata only (the file is
// never opened).
type Access struct {
	// Exists is false when the file does not exist (the other fields are
	// then empty).
	Exists bool
	// OwnerOnly is true when nobody but the owner (and, on Windows, SYSTEM,
	// Administrators and the account running this process) can read or
	// change the file.
	OwnerOnly bool
	// Others names whoever else can read or change it (empty when
	// OwnerOnly).
	Others []string
	// Detail is a one-line description: the mode, or the owner and DACL
	// summary.
	Detail string
	// Fix is the command that makes the file owner-only (chmod, or icacls
	// with SIDs, so it works in any system language).
	Fix string
}

// Inspect reports who can use path. A missing file is not an error
// (Exists false). On Windows an allow entry counts when it grants reading,
// writing, appending, or changing the access list or owner to anyone other
// than SYSTEM, Administrators, OWNER RIGHTS, the file's owner and the
// account running this process; entries that apply only to child objects
// and deny entries are ignored, and an entry of a type it cannot read
// counts (fail closed). On Unix any group or other permission counts.
func Inspect(path string) (Access, error) { return inspect(path) }

// ErrNotOwnerOnly is wrapped by CheckOwnerOnly's error.
var ErrNotOwnerOnly = errors.New("file is not owner-only")

// CheckOwnerOnly returns nil when path exists and is owner-only (see
// Inspect), an error wrapping fs.ErrNotExist when it does not exist, and an
// error wrapping ErrNotOwnerOnly, naming who else has access and the
// command that fixes it, otherwise. Loaders of secret files call it before
// reading them and refuse the file on error.
func CheckOwnerOnly(path string) error {
	acc, err := Inspect(path)
	if err != nil {
		return err
	}
	if !acc.Exists {
		return fmt.Errorf("%s: %w", filepath.Base(path), fs.ErrNotExist)
	}
	if !acc.OwnerOnly {
		return fmt.Errorf("%w: %s can also be read or changed by %s; restrict it with: %s",
			ErrNotOwnerOnly, filepath.Base(path), strings.Join(acc.Others, ", "), acc.Fix)
	}
	return nil
}

// OpenRead opens path for reading. On Windows it also shares delete access
// (FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE), which os.Open does
// not: CreateOwnerOnly's MoveFileW, and WriteOwnerOnly's rename, hold a
// handle with DELETE access on the file for a moment after it already has
// its final name, and an open that does not share delete fails then with
// ERROR_SHARING_VIOLATION. Sharing delete lets the file be renamed or
// replaced while it is read; the reader keeps the content it opened. On
// Unix it is os.Open. It checks nothing: loaders call CheckOwnerOnly first.
func OpenRead(path string) (*os.File, error) { return openRead(path) }
