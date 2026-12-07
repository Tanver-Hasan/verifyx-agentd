//go:build linux

package diag

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// unitDirs are where systemd unit files are installed.
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"}

// systemctlPaths are the only places systemctl is run from: an absolute,
// fixed path, never a PATH lookup.
var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// systemdProperties are the only fields kept from "systemctl show".
var systemdProperties = []string{"LoadState", "ActiveState", "SubState", "UnitFileState", "NRestarts", "ExecMainStatus"}

// collectService looks for a systemd unit named verifyx-agentd. It runs one
// fixed command line (no user input, minimal environment, 3 s timeout,
// 4 KiB of output read) and keeps allow-listed properties only. Only the
// diag command calls it; the console never runs a command.
func collectService(ctx context.Context) Service {
	s := Service{Manager: "systemd"}
	for _, d := range unitDirs {
		p := filepath.Join(d, serviceName+".service")
		if _, err := os.Stat(p); err == nil {
			s.UnitFiles = append(s.UnitFiles, p)
		}
	}
	bin := ""
	for _, p := range systemctlPaths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			bin = p
			break
		}
	}
	if bin == "" {
		s.Note = "systemctl not found (not a systemd host, or a container)"
		s.Collected = len(s.UnitFiles) > 0
		return s
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "show", serviceName+".service", "--no-pager",
		"--property="+strings.Join(systemdProperties, ","))
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=", "PATH=/usr/bin:/bin"}
	cmd.Stdin = nil
	var out bytes.Buffer
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		s.Note = "systemctl could not be run"
		return s
	}
	if err := cmd.Start(); err != nil {
		s.Note = "systemctl could not be run"
		return s
	}
	_, _ = io.Copy(&out, io.LimitReader(stdout, 4<<10))
	_, _ = io.Copy(io.Discard, stdout)
	_ = cmd.Wait()
	s.State = map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		for _, allowed := range systemdProperties {
			if k == allowed && len(v) <= 64 {
				s.State[k] = v
			}
		}
	}
	s.Collected = true
	if len(s.State) == 0 {
		s.Note = "systemctl gave no answer"
	}
	return s
}
