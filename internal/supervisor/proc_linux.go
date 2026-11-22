//go:build linux

package supervisor

import (
	"os/exec"
	"syscall"
	"time"
)

// configureChild must be given a command made with exec.CommandContext
// (it sets Cancel). // configureChild ties cloudflared's life to the agent on Linux:
//
//   - Pdeathsig: the kernel sends SIGTERM to cloudflared when the thread that
//     started it exits, which includes the agent being killed (SIGKILL,
//     OOM). The signal is tied to the creating thread, not the process, so
//     runOnce starts and waits for the child with its goroutine locked to
//     one OS thread (runtime.LockOSThread); that thread cannot exit while
//     the child runs. Go's fork path re-checks the parent after setting
//     Pdeathsig and signals the child itself if the parent already died.
//   - Setpgid: cloudflared runs in its own process group, so a terminal's
//     Ctrl-C (sent to the foreground group) reaches only the agent, which
//     then stops cloudflared deliberately: SIGTERM, then SIGKILL after
//     WaitDelay.
func configureChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
}

// attachChild has nothing to do on Linux.
func attachChild(*exec.Cmd) error { return nil }

// orphanProtection names the mechanism, for logs and status.
const orphanProtection = "pdeathsig"
