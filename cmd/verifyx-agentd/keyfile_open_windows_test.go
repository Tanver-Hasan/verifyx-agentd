//go:build windows

package main

import (
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile/localfiletest"
)

// makeKeyFileTooOpen lets BUILTIN\Users read path, which the key loaders
// refuse.
func makeKeyFileTooOpen(t *testing.T, path string) {
	localfiletest.UsersCanRead(t, path)
}
