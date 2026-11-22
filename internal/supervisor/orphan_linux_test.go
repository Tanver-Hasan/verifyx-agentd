//go:build linux

package supervisor

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// processGone reports whether pid has exited (absent or a zombie) within d.
func processGone(pid int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return true
		}
		if f := strings.Fields(string(raw)); len(f) > 2 && f[2] == "Z" {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func killProcess(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }
