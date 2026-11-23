// Package supervisor runs the connector transport (verifyx-transport) as a
// child process, restarting it with exponential backoff on exit. The
// transport credential is passed via environment, never on the command line
// or in logs.
//
// The transport's metrics listener (which serves /ready, /metrics and debug
// endpoints) is always pinned to a loopback address the agent chooses, so it
// is never exposed on another interface and the agent knows where to read
// readiness (package tunnelhealth).
//
// The transport's output is never passed through: output.go reads it line
// by line and logs neutral structured events; the raw lines are logged only
// at debug level.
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

// MetricsAuto selects a free loopback port for the transport's metrics
// listener at every start.
const MetricsAuto = "auto"

// Reporter receives supervisor transitions. exitReason is a short code set
// with StateBackingOff; metricsAddr is set with StateStarting.
type Reporter interface {
	TunnelState(state, exitReason, metricsAddr string)
	// TunnelBackoff is how long the supervisor waits before the next start,
	// reported right after each StateBackingOff.
	TunnelBackoff(d time.Duration)
}

// Config configures a Supervisor.
type Config struct {
	// Transport is the transport binary path; empty resolves as Resolve
	// does without flags.
	Transport   string
	TunnelToken string
	// MetricsAddr is the transport's metrics listen address: MetricsAuto (or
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
	// RawOutput, when not nil, receives every line the transport prints
	// (with the credential masked), unchanged otherwise. Wire it only at a
	// debug setting: the lines are the transport's own words.
	RawOutput func(line string)
}

// Supervisor runs and restarts the transport.
type Supervisor struct {
	path      string
	token     string
	metrics   string
	reporter  Reporter
	log       *slog.Logger
	onTick    func()
	rawOutput func(string)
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
		path:      ResolveBinary(cfg.Transport),
		token:     cfg.TunnelToken,
		metrics:   metrics,
		reporter:  cfg.Reporter,
		log:       log,
		onTick:    cfg.OnTick,
		rawOutput: cfg.RawOutput,
		tickEvery: TickInterval,
	}, nil
}

// Binary is the resolved transport path.
func (s *Supervisor) Binary() string { return s.path }

// MetricsAddr is the metrics address of the current (or last) transport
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
// (Config.OnTick), whether it is waiting on the transport or backing off.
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

// Run supervises the transport until ctx is cancelled. Each start gets a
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
		if s.reporter != nil {
			s.reporter.TunnelBackoff(backoff)
		}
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

// runOnce starts the transport and waits for it; it returns a short exit
// reason code.
func (s *Supervisor) runOnce(ctx context.Context) string {
	// Linux delivers the transport's parent-death signal when the thread that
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
	// Never passed through: each line becomes a neutral event (output.go).
	stdout := newLineWriter(func(l string) { s.handleLine("stdout", l) })
	stderr := newLineWriter(func(l string) { s.handleLine("stderr", l) })
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	configureChild(cmd)
	if cmd.WaitDelay == 0 {
		// Bounds Wait when a grandchild keeps the output pipes open.
		cmd.WaitDelay = 10 * time.Second
	}
	defer stdout.Flush()
	defer stderr.Flush()
	if err := cmd.Start(); err != nil {
		s.log.Error("transport start failed", "event", "agentd_tunnel_start_failed", "error_kind", "start_failed")
		return "start_failed"
	}
	if err := attachChild(cmd); err != nil {
		// the transport runs, but would outlive a killed agent.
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

// transportArgs is the transport's argv. argv[0] is always
// "verifyx-transport", whatever the file is called. The options are
// "tunnel" options, so they go before "run":
//
//   - --no-autoupdate: the transport never replaces its own binary; the
//     agent's release pins and checks the version it ships.
//   - --output json: one JSON object per log line, which output.go parses.
//   - --metrics: the loopback metrics listener (see package comment).
//
// The token is never on the command line.
func transportArgs(metricsAddr string) []string {
	return []string{BundledName, "tunnel", "--no-autoupdate", "--output", "json", "--metrics", metricsAddr, "run"}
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
// it for the transport to bind.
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

// ErrTransportNotRunnable is returned by Version when the transport binary
// cannot be started or prints no version. Its text names no binary.
var ErrTransportNotRunnable = errors.New("the connector transport is not runnable")

// Version runs "<transport> --version" (with the token-free child
// environment) and returns only the x.y.z version it prints, never the raw
// line. Errors wrap ErrTransportNotRunnable with a short kind and carry no
// path or output.
func Version(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ResolveBinary(path), "--version")
	cmd.Env = baseEnv(os.Environ(), runtime.GOOS)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w (%s)", ErrTransportNotRunnable, startErrorKind(err))
	}
	if v := ParseVersion(string(out)); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%w (no version in its output)", ErrTransportNotRunnable)
}

// startErrorKind is a short, path-free description of why a binary did not
// run.
func startErrorKind(err error) string {
	var ee *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return "not found"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.As(err, &ee):
		return fmt.Sprintf("exit code %d", ee.ExitCode())
	default:
		return "could not be started"
	}
}

// ParseVersion returns the first x.y.z token in s, for example "2026.6.0"
// from "<name> version 2026.6.0 (built 2026-06-08T11:16 UTC)".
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

// childEnvPrefix admits the transport's own TUNNEL_* settings (log level,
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
