// Package supervisor runs cloudflared as a child process, restarting it with
// exponential backoff on exit. The tunnel token is passed via environment, never
// on the command line or in logs.
//
// cloudflared's metrics listener (which serves /ready, /metrics and debug
// endpoints) is always pinned to a loopback address the agent chooses, so it
// is never exposed on another interface and the agent knows where to read
// readiness (package tunnelhealth).
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
)

// Supervisor states reported to a Reporter. They match the status package.
const (
	StateStarting   = "starting"
	StateRunning    = "running"
	StateBackingOff = "backing_off"
	StateStopped    = "stopped"
)

// MetricsAuto selects a free loopback port for cloudflared's metrics
// listener at every start.
const MetricsAuto = "auto"

// Reporter receives supervisor transitions. exitReason is a short code set
// with StateBackingOff; metricsAddr is set with StateStarting.
type Reporter interface {
	TunnelState(state, exitReason, metricsAddr string)
}

// Config configures a Supervisor.
type Config struct {
	// Cloudflared is the binary path; empty resolves via VERIFYX_CLOUDFLARED
	// or PATH (see ResolveBinary).
	Cloudflared string
	TunnelToken string
	// MetricsAddr is cloudflared's metrics listen address: MetricsAuto (or
	// empty) picks a free 127.0.0.1 port at each start; anything else must be
	// a loopback host:port.
	MetricsAddr string
	// Reporter, when not nil, receives state transitions.
	Reporter Reporter
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// OnTick, when not nil, is called at least every TickInterval while the
	// supervision loop runs (liveness).
	OnTick func()
}

// Supervisor runs and restarts cloudflared.
type Supervisor struct {
	path      string
	token     string
	metrics   string
	reporter  Reporter
	log       *slog.Logger
	onTick    func()
	tickEvery time.Duration

	mu          sync.Mutex
	currentAddr string
}

// New validates cfg and returns a Supervisor. It does not start anything.
func New(cfg Config) (*Supervisor, error) {
	if cfg.TunnelToken == "" {
		return nil, errors.New("supervisor: tunnel token is required")
	}
	metrics := cfg.MetricsAddr
	if metrics == "" {
		metrics = MetricsAuto
	}
	if metrics != MetricsAuto {
		if err := loopback.ValidateListen(metrics); err != nil {
			return nil, fmt.Errorf("tunnel metrics address: %w", err)
		}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Supervisor{
		path:      ResolveBinary(cfg.Cloudflared),
		token:     cfg.TunnelToken,
		metrics:   metrics,
		reporter:  cfg.Reporter,
		log:       log,
		onTick:    cfg.OnTick,
		tickEvery: TickInterval,
	}, nil
}

// ResolveBinary returns the cloudflared binary to run: path when set, else
// VERIFYX_CLOUDFLARED, else the bundled "verifyx-transport" on PATH, else
// "cloudflared".
func ResolveBinary(path string) string {
	if path == "" {
		path = os.Getenv("VERIFYX_CLOUDFLARED")
	}
	if path == "" {
		// Prefer the bundled neutral name; fall back to a system cloudflared
		// for source builds. argv[0] is masked either way.
		if _, err := exec.LookPath("verifyx-transport"); err == nil {
			path = "verifyx-transport"
		} else {
			path = "cloudflared"
		}
	}
	return path
}

// Binary is the resolved cloudflared path.
func (s *Supervisor) Binary() string { return s.path }

// MetricsAddr is the metrics address of the current (or last) cloudflared
// process, "" before the first start.
func (s *Supervisor) MetricsAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentAddr
}

func (s *Supervisor) report(state, exitReason, metricsAddr string) {
	if s.reporter != nil {
		s.reporter.TunnelState(state, exitReason, metricsAddr)
	}
}

// TickInterval is how often the supervision loop reports that it is alive
// (Config.OnTick), whether it is waiting on cloudflared or backing off.
const TickInterval = 15 * time.Second

func (s *Supervisor) tick() {
	if s.onTick != nil {
		s.onTick()
	}
}

// sleep waits d (or until ctx ends), ticking meanwhile.
func (s *Supervisor) sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	ticker := time.NewTicker(s.tickEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-ticker.C:
			s.tick()
		}
	}
}

// Run supervises cloudflared until ctx is cancelled. Each start gets a
// metrics address (a fresh free port in auto mode, so a port taken between
// choosing and binding costs one restart, not a stuck agent).
func (s *Supervisor) Run(ctx context.Context) error {
	backoff := time.Second
	const maxBackoff = 5 * time.Minute
	restarts := 0
	defer s.report(StateStopped, "", "")
	for {
		s.tick()
		if err := ctx.Err(); err != nil {
			return err
		}
		reason := s.runOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		restarts++
		s.report(StateBackingOff, reason, "")
		s.log.Warn("transport exited; restarting", "event", "agentd_tunnel_exited",
			"exit_reason", reason, "backoff", backoff, "restart_count", restarts)
		if !s.sleep(ctx, backoff) {
			return ctx.Err()
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// runOnce starts cloudflared and waits for it; it returns a short exit
// reason code.
func (s *Supervisor) runOnce(ctx context.Context) string {
	// Linux delivers cloudflared's parent-death signal when the thread that
	// started it exits (proc_linux.go), so start and wait on one locked OS
	// thread. Harmless elsewhere.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	addr := s.metrics
	if addr == MetricsAuto {
		free, err := freeLoopbackAddr()
		if err != nil {
			s.log.Error("no free loopback port for tunnel metrics", "event", "agentd_tunnel_metrics_port_failed")
			return "start_failed"
		}
		addr = free
	}
	s.mu.Lock()
	s.currentAddr = addr
	s.mu.Unlock()
	s.report(StateStarting, "", addr)

	cmd := exec.CommandContext(ctx, s.path)
	cmd.Args = transportArgs(addr)
	cmd.Env = childEnv(os.Environ(), runtime.GOOS, s.token)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	configureChild(cmd)
	if err := cmd.Start(); err != nil {
		s.log.Error("transport start failed", "event", "agentd_tunnel_start_failed", "error_kind", "start_failed")
		return "start_failed"
	}
	if err := attachChild(cmd); err != nil {
		// cloudflared runs, but would outlive a killed agent.
		s.log.Warn("transport not tied to the agent's lifetime", "event", "agentd_tunnel_orphan_protection_failed",
			"mode", orphanProtection, "error_kind", "attach_failed")
	}
	s.report(StateRunning, "", "")
	s.log.Info("transport started", "event", "agentd_tunnel_started", "metrics_address", addr, "mode", orphanProtection)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ticker := time.NewTicker(s.tickEvery)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return exitReason(err)
		case <-ticker.C:
			s.tick()
		}
	}
}

// transportArgs is cloudflared's argv. argv[0] is masked: ps shows
// "verifyx-transport", not the real binary name. --metrics is a "tunnel"
// option, so it goes before "run" (cloudflared tunnel --metrics <addr> run).
// The token is never on the command line.
func transportArgs(metricsAddr string) []string {
	return []string{"verifyx-transport", "tunnel", "--metrics", metricsAddr, "run"}
}

func exitReason(err error) string {
	if err == nil {
		return "exited_cleanly"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return fmt.Sprintf("exit_code_%d", code)
		}
		return "killed"
	}
	return "wait_failed"
}

// freeLoopbackAddr asks the kernel for a free 127.0.0.1 port and releases
// it for cloudflared to bind.
func freeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return "", err
	}
	return addr, nil
}

// Version runs "<cloudflared> --version" (with the token-free child
// environment) and returns the x.y.z version it prints.
func Version(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ResolveBinary(path), "--version")
	cmd.Env = baseEnv(os.Environ(), runtime.GOOS)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("cloudflared --version: %w", err)
	}
	if v := ParseVersion(string(out)); v != "" {
		return v, nil
	}
	return "", errors.New("cloudflared --version: no version in output")
}

// ParseVersion returns the first x.y.z token in s, for example "2026.6.0"
// from "cloudflared version 2026.6.0 (built 2026-06-08T11:16 UTC)".
func ParseVersion(s string) string {
	for _, f := range strings.Fields(s) {
		f = strings.Trim(f, "()")
		var a, b, c int
		if n, err := fmt.Sscanf(f, "%d.%d.%d", &a, &b, &c); n == 3 && err == nil {
			return fmt.Sprintf("%d.%d.%d", a, b, c)
		}
	}
	return ""
}

// Variables the transport may need, by exact name. Everything else in the
// agent's environment (for example a directory bind password, the agent
// credential, cloud credentials) is withheld from the child.
var (
	childEnvCommon = []string{
		"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TZ", "LANG", "LC_ALL",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
		"NO_AUTOUPDATE",
	}
	childEnvWindows = []string{
		"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP",
		"USERPROFILE", "USERNAME", "USERDOMAIN", "APPDATA", "LOCALAPPDATA", "ProgramData",
		"ProgramFiles", "HOMEDRIVE", "HOMEPATH", "COMPUTERNAME",
	}
)

// childEnvPrefix admits cloudflared's own TUNNEL_* settings (log level,
// protocol, metrics); TUNNEL_TOKEN is always replaced by the agent's token.
// The agent passes --metrics on the command line, which takes precedence
// over a TUNNEL_METRICS variable.
const childEnvPrefix = "TUNNEL_"

// childEnv builds the transport's environment from an explicit allow-list of
// the parent's variables plus TUNNEL_TOKEN. Names compare case-insensitively
// on Windows, where the environment is case-insensitive.
func childEnv(parent []string, goos, tunnelToken string) []string {
	return append(baseEnv(parent, goos), "TUNNEL_TOKEN="+tunnelToken)
}

// baseEnv is childEnv without TUNNEL_TOKEN.
func baseEnv(parent []string, goos string) []string {
	windows := goos == "windows"
	allowed := append([]string(nil), childEnvCommon...)
	if windows {
		allowed = append(allowed, childEnvWindows...)
	}
	match := func(a, b string) bool {
		if windows {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	hasPrefix := func(name string) bool {
		if windows {
			return len(name) >= len(childEnvPrefix) && strings.EqualFold(name[:len(childEnvPrefix)], childEnvPrefix)
		}
		return strings.HasPrefix(name, childEnvPrefix)
	}
	out := make([]string, 0, len(allowed)+1)
	for _, kv := range parent {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		if match(name, "TUNNEL_TOKEN") {
			continue
		}
		keep := hasPrefix(name)
		for _, a := range allowed {
			if match(name, a) {
				keep = true
				break
			}
		}
		if keep {
			out = append(out, kv)
		}
	}
	return out
}
