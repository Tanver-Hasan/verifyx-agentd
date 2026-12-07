//go:build !windows

package main

import (
	"os"
	"testing"
)

// makeKeyFileTooOpen makes path group- and world-readable, which the key
// loaders refuse.
func makeKeyFileTooOpen(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}
