// Package console is the agent's local admin console: a small server-rendered
// web UI on its own loopback listener, off unless run --console-listen is set.
//
// It runs in the same process as the directory service account, so it is
// built to the standard of a credential-holding daemon's local API:
//
//   - Proof of local privilege, no password database. At every start the
//     agent writes a one-time sign-in code to console.token beside the state
//     file (owner-only). The code is exchanged once, through a POST form, for
//     a session; a fresh code then replaces it in the file, so the file never
//     holds a used code. Whoever can read the state directory can already
//     read the tunnel token, so the console grants nothing new.
//   - Sessions: 256-bit random id in an HttpOnly, SameSite=Strict cookie
//     (no Secure flag: this is plain HTTP on loopback), stored server-side
//     only as a SHA-256 digest; 15 minutes idle, 8 hours absolute, at most
//     MaxSessions, all gone on restart.
//   - Every request: the Host header must name this listener exactly
//     (DNS-rebinding defence); a strict set of security headers; no CORS.
//   - Every non-GET: a same-origin signal (Sec-Fetch-Site / Origin, see
//     checkOrigin) and a per-session synchronizer token. GET handlers change
//     nothing; the support bundle download is a POST.
//   - html/template escaping everywhere, no script, no inline style, no
//     external resource: two embedded stylesheets (the design system's
//     standalone sheet and console.css) and charts drawn as inline SVG on
//     the server.
//   - Every state-changing action is logged as agentd_console_action with
//     its name and outcome only.
//
// It never serves /v1/* (the bridge), /status or /events (the status
// listener), and never shows a token, password, session id, or anything from
// bridge traffic other than counts, durations and result codes.
package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// Limits and timeouts.
const (
	TokenFileName = "console.token"

	MaxSessions     = 4
	SessionIdle     = 15 * time.Minute
	SessionLifetime = 8 * time.Hour

	// Failed sign-ins: more than MaxLoginFailures within LoginFailureWindow
	// locks sign-in for LoginLockout.
	MaxLoginFailures   = 5
	LoginFailureWindow = time.Minute
	LoginLockout       = time.Minute

	maxBodyBytes    = 16 << 10
	shutdownTimeout = 5 * time.Second
	checksTimeout   = 90 * time.Second
	syncTimeout     = 20 * time.Second
	directoryTimout = 30 * time.Second
	bundleTimeout   = 90 * time.Second
	loginCookieAge  = 10 * time.Minute
)

// StatusSource is the agent's status registry.
type StatusSource interface {
	Snapshot() status.Snapshot
	Events() []status.Event
}

// Directory is the running directory bridge's local tools (*bridge.Server).
type Directory interface {
	Query(ctx context.Context, q bridge.Query) (*bridge.QueryResult, error)
	Lookup(ctx context.Context, attribute, value string) (*bridge.QueryResult, error)
	LoginAttributes() []string
	ProbeTLS(ctx context.Context) (*ldapconn.TLSInfo, error)
	LookupFilter(attribute, value string) (string, error)
	Effective() bridge.EffectiveConfig
	VerifySettings() bridge.VerifySettings
}

// Settings are the agent's flags and file locations, shown on the
// configuration screen.
type Settings struct {
	Version string
	// Executable is the agent's own path (resolved os.Executable; "" when
	// unknown). The sign-in instructions build the "console url" command
	// from it.
	Executable       string
	StatePath        string
	BridgeConfigPath string
	Transport        string
	StatusListen     string
	TunnelMetrics    string
	// ControlPlaneURL is the enrolled control plane (no credentials); the
	// connection screen shows which proxy, if any, reaches it.
	ControlPlaneURL string
}

// SentReport is the health report the agent last built for a heartbeat.
type SentReport struct {
	At     time.Time
	Health heartbeat.Health
}

// Deps are the agent functions the console calls. Every action goes through
// the same code path as the agent or the CLI.
type Deps struct {
	Status StatusSource
	// Routes returns the allow-list as last synced.
	Routes func() []allowlist.Route
	// SyncRoutes runs one immediate route sync.
	SyncRoutes func(context.Context) error
	// RunChecks runs the doctor checks.
	RunChecks func(context.Context) []doctor.Report
	// Directory is nil when the bridge is off.
	Directory Directory
	// WriteBundle writes the support bundle zip.
	WriteBundle func(context.Context, io.Writer) error
	// LastReport returns the last health report sent, or nil before the
	// first heartbeat. Optional.
	LastReport func() *SentReport
	Settings   Settings
	Logger     *slog.Logger
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Credentials is the content of console.token.
type Credentials struct {
	URL  string `json:"url"`
	Code string `json:"code"`
}

type session struct {
	csrf     string
	created  time.Time
	lastSeen time.Time
	checks   *checksResult
}

type checksResult struct {
	At       time.Time
	Duration time.Duration
	Reports  []doctor.Report
}

type certResult struct {
	At   time.Time
	Info *ldapconn.TLSInfo
	Err  string
}

// Server is the console.
type Server struct {
	ln         net.Listener
	deps       Deps
	log        *slog.Logger
	now        func() time.Time
	hostOK     func(string) bool
	addr       string
	tokenPath  string
	cookieName string
	pages      map[string]*template.Template

	mu          sync.Mutex
	codeHash    [32]byte
	sessions    map[[32]byte]*session
	loginFails  []time.Time
	lockedUntil time.Time
	lastCert    *certResult

	checksMu      sync.Mutex // held while a check run is in progress
	checksRunning atomic.Bool

	syncLimit   *limiter
	dirLimit    *limiter
	certLimit   *limiter
	bundleLimit *limiter
}

// Listen validates addr as loopback, listens, and checks the bound address.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := loopback.ValidateListen(addr); err != nil {
		return nil, fmt.Errorf("console listener: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("console listener: %w", err)
	}
	if !loopback.IsLoopbackAddr(ln.Addr()) {
		_ = ln.Close()
		return nil, errors.New("console listener: refusing to serve on a non-loopback address")
	}
	return ln, nil
}

// New prepares the console on ln (from Listen) and writes the first one-time
// code to console.token in stateDir. Nothing is served until Serve.
func New(ln net.Listener, stateDir string, deps Deps) (*Server, error) {
	if !loopback.IsLoopbackAddr(ln.Addr()) {
		return nil, errors.New("console listener: refusing to serve on a non-loopback address")
	}
	if deps.Status == nil || deps.Routes == nil || deps.SyncRoutes == nil || deps.RunChecks == nil || deps.WriteBundle == nil {
		return nil, errors.New("console: missing dependencies")
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	pages, err := parsePages()
	if err != nil {
		return nil, err
	}
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	s := &Server{
		ln:          ln,
		deps:        deps,
		log:         log,
		now:         now,
		hostOK:      loopback.HostChecker(addr),
		addr:        addr,
		tokenPath:   filepath.Join(stateDir, TokenFileName),
		cookieName:  "verifyx_console_" + port,
		pages:       pages,
		sessions:    map[[32]byte]*session{},
		syncLimit:   newLimiter(1, 10*time.Second),
		dirLimit:    newLimiter(10, time.Minute),
		certLimit:   newLimiter(1, 10*time.Second),
		bundleLimit: newLimiter(1, 30*time.Second),
	}
	s.mu.Lock()
	err = s.rotateCodeLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Addr is the listener address.
func (s *Server) Addr() string { return s.addr }

// TokenPath is where console.token is written.
func (s *Server) TokenPath() string { return s.tokenPath }

// Serve serves until ctx is cancelled, then shuts down and removes
// console.token. Sessions live only in memory and end with the process.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      checksTimeout + 30*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(s.ln) }()
	s.log.Info("console listener started", "event", "agentd_console_listening", "listen", s.addr)
	defer func() { _ = os.Remove(s.tokenPath) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("console listener: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func newSecret() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return hex.EncodeToString(b[:])
}

func digest(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func equalDigest(a, b [32]byte) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }

// rotateCodeLocked makes a new one-time code and writes it to console.token.
// The previous code stops working at once. s.mu must be held.
func (s *Server) rotateCodeLocked() error {
	code := newSecret()
	doc, err := json.Marshal(Credentials{URL: "http://" + s.addr + "/", Code: code})
	if err != nil {
		return err
	}
	if err := localfile.WriteOwnerOnly(s.tokenPath, doc); err != nil {
		// Without a readable code nobody can sign in; keep the old digest
		// invalid rather than valid.
		s.codeHash = digest(newSecret())
		return fmt.Errorf("console token: %w", err)
	}
	s.codeHash = digest(code)
	return nil
}

// ReadCredentials reads console.token from stateDir.
func ReadCredentials(stateDir string) (Credentials, error) {
	path := filepath.Join(stateDir, TokenFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Credentials{}, fmt.Errorf("the console is not running or not enabled (no %s)", path)
	}
	if err != nil {
		return Credentials{}, fmt.Errorf("read %s: %w", path, err)
	}
	var c Credentials
	if err := json.Unmarshal(raw, &c); err != nil || c.Code == "" || !strings.HasPrefix(c.URL, "http://") {
		return Credentials{}, fmt.Errorf("%s is not a valid console token file", path)
	}
	return c, nil
}

// limiter allows at most max events per window.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   []time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window}
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.hits[:0]
	for _, t := range l.hits {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	l.hits = kept
	if len(l.hits) >= l.max {
		return false
	}
	l.hits = append(l.hits, now)
	return true
}

// login exchanges a one-time code for a session. It returns the new
// session id, or "" with a reason ("locked", "invalid").
func (s *Server) login(code string) (string, string) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Before(s.lockedUntil) {
		return "", "locked"
	}
	kept := s.loginFails[:0]
	for _, t := range s.loginFails {
		if now.Sub(t) < LoginFailureWindow {
			kept = append(kept, t)
		}
	}
	s.loginFails = kept
	if code == "" || !equalDigest(digest(code), s.codeHash) {
		s.loginFails = append(s.loginFails, now)
		if len(s.loginFails) >= MaxLoginFailures {
			s.lockedUntil = now.Add(LoginLockout)
			s.loginFails = nil
		}
		return "", "invalid"
	}
	// The code is spent: replace it before anything else.
	if err := s.rotateCodeLocked(); err != nil {
		s.log.Error("console code rotation failed", "event", "agentd_console_code_rotation_failed")
	}
	s.loginFails = nil
	s.expireLocked(now)
	if len(s.sessions) >= MaxSessions {
		// Evict the least recently used session so the operator is never
		// locked out of their own console.
		var oldestKey [32]byte
		var oldest time.Time
		first := true
		for k, v := range s.sessions {
			if first || v.lastSeen.Before(oldest) {
				oldestKey, oldest, first = k, v.lastSeen, false
			}
		}
		delete(s.sessions, oldestKey)
	}
	id := newSecret()
	s.sessions[digest(id)] = &session{csrf: newSecret(), created: now, lastSeen: now}
	return id, ""
}

func (s *Server) expireLocked(now time.Time) {
	for k, v := range s.sessions {
		if now.Sub(v.lastSeen) >= SessionIdle || now.Sub(v.created) >= SessionLifetime {
			delete(s.sessions, k)
		}
	}
}

// sessionFor returns the live session named by the request's cookie (and
// refreshes its idle timer), and whether a cookie was presented at all.
func (s *Server) sessionFor(r *http.Request) (*session, [32]byte, bool) {
	c, err := r.Cookie(s.cookieName)
	if err != nil || c.Value == "" {
		return nil, [32]byte{}, false
	}
	key := digest(c.Value)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	sess, ok := s.sessions[key]
	if !ok {
		return nil, key, true
	}
	sess.lastSeen = now
	return sess, key, true
}

func (s *Server) endSession(key [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, key)
}

// sessionCSRF returns the session's synchronizer token.
func (s *Server) sessionCSRF(sess *session) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sess.csrf
}

func (s *Server) setSessionChecks(sess *session, c *checksResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.checks = c
}

func (s *Server) sessionChecks(sess *session) *checksResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sess.checks
}

// action logs a state-changing action: its fixed name and outcome only.
func (s *Server) action(name, outcome string) {
	s.log.Info("console action", "event", "agentd_console_action", "action", name, "outcome", outcome)
}
