//go:build !linux

package diag

import (
	"context"
	"runtime"
)

// collectService is not implemented here: on Windows the agent runs from a
// Scheduled Task, and reading it would need an external command or a new
// dependency.
func collectService(context.Context) Service {
	if runtime.GOOS == "windows" {
		return Service{Manager: "windows", Note: "not collected; check the Scheduled Task named " + serviceName + " in Task Scheduler"}
	}
	return Service{Manager: runtime.GOOS, Note: "not collected on this platform"}
}
