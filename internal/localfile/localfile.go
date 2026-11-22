// Package localfile writes the agent's small local credential files
// (status.token, console.token) the same way everywhere: owner-only, atomic.
package localfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WriteOwnerOnly writes data to path atomically (temporary file plus
// rename) with mode 0600, creating the directory with mode 0700 if needed.
// On Windows the mode bits only set read-only; the file inherits the
// directory's ACL, which is what protects it there.
func WriteOwnerOnly(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
