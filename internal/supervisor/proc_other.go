//go:build !linux && !windows

package supervisor

import "os/exec"

// configureChild: other systems have no portable parent-death signal, so a
// killed agent can leave cloudflared running (it is stopped only when run
// cancels it).
func configureChild(*exec.Cmd) {}

func attachChild(*exec.Cmd) error { return nil }

const orphanProtection = "none"
