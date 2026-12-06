package diag

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

// unavailable is the value of a fact this platform or account cannot read.
const unavailable = "unavailable"

// System is system.json: facts about the host, each from a named source.
// A fact that cannot be read is "unavailable" (or null), never an error.
type System struct {
	OS             string  `json:"os"`
	OSVersion      string  `json:"os_version"`
	Kernel         string  `json:"kernel"`
	Arch           string  `json:"arch"`
	CPUs           int     `json:"cpus"`
	MemoryTotalMB  *uint64 `json:"memory_total_mb"`
	MemoryAvailMB  *uint64 `json:"memory_available_mb"`
	UptimeSeconds  *int64  `json:"system_uptime_seconds"`
	TimeZone       string  `json:"time_zone"`
	UTCOffset      string  `json:"utc_offset"`
	Elevated       string  `json:"elevated"` // "yes", "no" or "unavailable"
	Account        string  `json:"account"`  // the account name only
	Container      string  `json:"container"`
	GoVersion      string  `json:"go_version"`
	AgentVersion   string  `json:"agent_version"`
	Executable     Binary  `json:"executable"`
	Transport      Binary  `json:"transport"`
	StateVolumeMB  *uint64 `json:"state_volume_free_mb"`
	StateDirectory string  `json:"state_directory"`
}

// Binary is a program file: its path and SHA-256, so support can match it
// to a release.
type Binary struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Note   string `json:"note,omitempty"`
}

// collectSystem reads the host facts. stateDir may be "".
func collectSystem(version, transportPath, transportSource, stateDir string, now time.Time) System {
	s := System{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		CPUs:         runtime.NumCPU(),
		GoVersion:    runtime.Version(),
		AgentVersion: version,
		Account:      unavailable,
		Container:    containerKind(),
	}
	s.OSVersion, s.Kernel = osVersion()
	s.MemoryTotalMB, s.MemoryAvailMB = memoryMB()
	s.UptimeSeconds = systemUptime()
	s.Elevated = elevated()
	zone, offset := now.Zone()
	s.TimeZone = zone
	s.UTCOffset = formatOffset(offset)
	if u, err := user.Current(); err == nil {
		s.Account = u.Username
	}
	if exe, err := os.Executable(); err == nil {
		s.Executable = hashFile(exe)
	} else {
		s.Executable = Binary{Note: unavailable}
	}
	switch {
	case transportPath == "":
		s.Transport = Binary{Note: "not found"}
	case transportSource == supervisor.SourceFallback:
		// The last PATH fallback (source builds) is the upstream binary
		// name: hash what PATH finds, but do not repeat the name or path.
		s.Transport = Binary{Note: "PATH fallback for source builds (not the shipped verifyx-transport)"}
		if p, err := exec.LookPath(transportPath); err == nil {
			s.Transport.SHA256 = hashFile(p).SHA256
		}
	case transportSource == supervisor.SourcePath:
		if p, err := exec.LookPath(transportPath); err == nil {
			s.Transport = hashFile(p)
		} else {
			s.Transport = Binary{Path: transportPath, Note: "not found on PATH"}
		}
	default:
		s.Transport = hashFile(transportPath)
	}
	if stateDir != "" {
		s.StateDirectory = stateDir
		s.StateVolumeMB = freeDiskMB(existingParent(stateDir))
	}
	return s
}

func formatOffset(seconds int) string {
	sign := "+"
	if seconds < 0 {
		sign, seconds = "-", -seconds
	}
	return sign + time.Duration(seconds*int(time.Second)).String()
}

// maxHashBytes bounds how much of a binary is hashed (the agent and the
// transport are far smaller).
const maxHashBytes = 512 << 20

func hashFile(path string) Binary {
	b := Binary{Path: path}
	f, err := os.Open(path)
	if err != nil {
		b.Note = "not readable"
		return b
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashBytes)); err != nil {
		b.Note = "not readable"
		return b
	}
	b.SHA256 = hex.EncodeToString(h.Sum(nil))
	return b
}

// existingParent returns dir, or its nearest existing parent, so the free
// space of a state directory that does not exist yet is still reported.
func existingParent(dir string) string {
	for d := dir; ; {
		if _, err := os.Stat(d); err == nil {
			return d
		}
		parent := parentDir(d)
		if parent == d {
			return d
		}
		d = parent
	}
}

func parentDir(d string) string {
	d = strings.TrimRight(d, `/\`)
	i := strings.LastIndexAny(d, `/\`)
	switch {
	case i < 0:
		return d
	case i == 0:
		return d[:1]
	case i == 2 && d[1] == ':':
		return d[:3]
	}
	return d[:i]
}

// containerKind detects a container from files the runtimes create; it
// reads only their presence or a few known words.
func containerKind() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	if _, ok := os.LookupEnv("KUBERNETES_SERVICE_HOST"); ok {
		return "kubernetes"
	}
	raw, err := readSmall("/proc/1/cgroup")
	if err != nil {
		return "none detected"
	}
	for _, w := range []string{"kubepods", "docker", "containerd", "libpod", "lxc"} {
		if strings.Contains(raw, w) {
			return w
		}
	}
	return "none detected"
}

// readSmall reads at most 64 KiB of a system file.
func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return string(b), err
}

func u64(v uint64) *uint64 { return &v }
func i64(v int64) *int64   { return &v }
