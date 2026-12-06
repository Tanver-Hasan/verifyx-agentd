//go:build !windows

package localfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// createOwnerOnly creates path (which must not exist) for writing with mode
// 0600 (the umask can only narrow it).
func createOwnerOnly(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	perm := fi.Mode().Perm()
	acc := Access{Exists: true, OwnerOnly: perm&0o077 == 0, Detail: fmt.Sprintf("mode %04o", perm),
		Fix: fmt.Sprintf("chmod 600 '%s'", path)}
	if perm&0o070 != 0 {
		acc.Others = append(acc.Others, "the file's group")
	}
	if perm&0o007 != 0 {
		acc.Others = append(acc.Others, "every other user")
	}
	return acc, nil
}

// placeNoReplace links tmp at path, failing with fs.ErrExist when path
// exists (link(2) never replaces its target).
func placeNoReplace(tmp, path string) error {
	err := os.Link(tmp, path)
	var le *os.LinkError
	if errors.As(err, &le) && (errors.Is(le.Err, syscall.EPERM) || errors.Is(le.Err, syscall.ENOTSUP) || errors.Is(le.Err, syscall.EOPNOTSUPP)) {
		return errNoHardLinks
	}
	return err
}

func openRead(path string) (*os.File, error) { return os.Open(path) }
