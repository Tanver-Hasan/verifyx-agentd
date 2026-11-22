//go:build linux || windows

package supervisor

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestChildDiesWithKilledAgent kills a stand-in agent without a clean stop
// (SIGKILL / TerminateProcess) and checks that the child it started the way
// runOnce does is stopped by the OS (Pdeathsig on Linux, a kill-on-close
// Job Object on Windows).
func TestChildDiesWithKilledAgent(t *testing.T) {
	agent := exec.Command(os.Args[0], "-test.run=^$")
	agent.Env = append(os.Environ(), "VERIFYX_ORPHAN_ROLE=agent")
	out, err := agent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "PID ") {
		_ = agent.Process.Kill()
		t.Fatalf("agent helper said %q (%v)", line, err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PID ")))
	if processGone(pid, 0) {
		t.Fatal("child not running before the kill")
	}
	if err := agent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = agent.Wait()
	if !processGone(pid, 10*time.Second) {
		killProcess(pid)
		t.Fatalf("child %d outlived the killed agent (mode %s)", pid, orphanProtection)
	}
}
