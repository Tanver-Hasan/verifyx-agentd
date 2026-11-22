package supervisor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"
)

// orphanHelper runs the test binary as a stand-in agent (it starts a child
// the way runOnce does and prints the child's pid) or as that child (it
// sleeps). It reports whether it ran a helper role.
func orphanHelper() bool {
	switch os.Getenv("VERIFYX_ORPHAN_ROLE") {
	case "child":
		time.Sleep(2 * time.Minute)
		return true
	case "agent":
		runtime.LockOSThread()
		// configureChild sets Cancel, which needs CommandContext, as in runOnce.
		cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "VERIFYX_ORPHAN_ROLE=child")
		configureChild(cmd)
		if err := cmd.Start(); err != nil {
			fmt.Println("ERR", err)
			os.Exit(1)
		}
		if err := attachChild(cmd); err != nil {
			fmt.Println("ERR", err)
			os.Exit(1)
		}
		fmt.Println("PID", cmd.Process.Pid)
		time.Sleep(2 * time.Minute)
		return true
	}
	return false
}
