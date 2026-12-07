package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
)

const (
	routeHealth      = "/v1/health"
	routeSearch      = "/v1/search"
	routeVerify      = "/v1/verify-credentials"
	routeResolve     = "/v1/resolve-groups"
	maxResponseBytes = 4 << 20
	shutdownTimeout  = 10 * time.Second
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)

// Deps are the bridge's injectable dependencies. Zero values select the
// production implementation.
type Deps struct {
	// Logger receives structured JSON events. Nil discards.
	Logger *slog.Logger
	// Version is reported by /v1/health as bridge_version.
	Version string
	// Directory overrides the LDAP client (tests).
	Directory ldapconn.Directory
	// JWKSClient overrides the HTTP client used to fetch the issuer JWKS.
	JWKSClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
	// Reporter, when not nil, receives authorisation decisions, directory
	// health results and JWKS fetch outcomes.
	Reporter Reporter
	// Keys opens passwords for POST /v1/verify-credentials. Nil leaves that
	// route answering 503 not_configured (the local tools do not need it).
	Keys PasswordKeys
	// AccountRefs derives account_ref for POST /v1/verify-credentials
	// (*accountref.Key). Nil omits account_ref from every reply.
	AccountRefs AccountRefs
	// ResponseKeys signs every response written after the request token
	// was verified (*respkey.Ring; doc.go, "Response signatures"). Nil
	// sends responses unsigned (the local tools do not need it).
	ResponseKeys ResponseSigner
}

// Reporter receives the bridge's health signals. reason is the reqauth
// reason code of a denial; it never carries request data. Implementations
// must not block.
type Reporter interface {
	BridgeAuth(allowed bool, reason string)
	// BridgeLDAPHealth reports a directory health check: errKind is "" when
	// reachable, otherwise errorKind's code ("bind_failed" when the
	// directory refused the service account, "unavailable", ...).
	BridgeLDAPHealth(reachable bool, errKind string)
	// BridgeJWKSFetch reports a JWKS fetch and, on success, the key ids of
	// the usable keys (public identifiers).
	BridgeJWKSFetch(ok bool, kids []string)
	// BridgeAuthentication counts one completed credential check by result
	// code (one of VerifyResults) and how long it took.
	BridgeAuthentication(result string, d time.Duration)
	// BridgeDirectoryInfo reports what the rootDSE says: the directory kind
	// (KindActiveDirectory or KindLDAP) and how many naming contexts it
	// publishes.
	BridgeDirectoryInfo(kind string, namingContexts int)
	// BridgeLockoutPolicy records the directory lockout policy the bridge
	// read and the failure budget it applies to users without a
	// fine-grained policy: policy is one of PolicyDomain, PolicyUnreadable,
	// PolicyNotAD or PolicyUnknown; threshold and durationSeconds are -1
	// when unknown (durationSeconds 0: until an administrator unlocks).
	BridgeLockoutPolicy(policy string, threshold, durationSeconds, configuredMax, effectiveMax, cooldownSeconds int)
}

// AccountRefs derives the opaque account reference from a canonical
// immutable id (*accountref.Key).
type AccountRefs interface {
	Ref(id string) string
}

// ResponseSigner signs one response: the request token's jti, the HTTP
// status and the exact body bytes (*respkey.Ring).
type ResponseSigner interface {
	Sign(jti string, status int, body []byte) (string, error)
}

// PasswordKeys opens an HPKE-encrypted password (*credkey.Ring).
type PasswordKeys interface {
	Open(kid string, enc, ct, info, aad []byte) ([]byte, error)
}

type nopReporter struct{}

func (nopReporter) BridgeAuth(bool, string)                             {}
func (nopReporter) BridgeLDAPHealth(bool, string)                       {}
func (nopReporter) BridgeJWKSFetch(bool, []string)                      {}
func (nopReporter) BridgeAuthentication(string, time.Duration)          {}
func (nopReporter) BridgeDirectoryInfo(string, int)                     {}
func (nopReporter) BridgeLockoutPolicy(string, int, int, int, int, int) {}

// Server is the directory bridge HTTP server.
type Server struct {
	cfg     *Config
	log     *slog.Logger
	version string
	dir     ldapconn.Directory
	auth    *reqauth.Verifier
	allow   map[string]string
	now     func() time.Time
	report  Reporter

	keys     PasswordKeys
	refs     AccountRefs
	signer   ResponseSigner
	cred     ldapconn.CredentialDirectory
	gate     *rateGate
	throttle *failureThrottle

	// infoMu guards the directory facts read from the rootDSE and the
	// lockout policy (dirinfo.go).
	infoMu sync.Mutex
	root   *rootInfo
	policy policyCache
}

// New builds a Server from a loaded configuration. It does not listen or
// connect to the directory.
func New(cfg *Config, deps Deps) (*Server, error) {
	if cfg == nil || cfg.LDAP.baseDN == nil {
		return nil, errors.New("bridge: configuration must come from LoadConfig or ParseConfig")
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	log = log.With("component", "directory_bridge", "connector_id", cfg.ConnectorID)
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	var report Reporter = nopReporter{}
	if deps.Reporter != nil {
		report = deps.Reporter
	}
	auth, err := reqauth.New(reqauth.Config{
		Issuer:      cfg.Issuer,
		ConnectorID: cfg.ConnectorID,
		HTTPClient:  deps.JWKSClient,
		Now:         now,
		OnJWKSFetch: report.BridgeJWKSFetch,
	})
	if err != nil {
		return nil, err
	}
	dir := deps.Directory
	if dir == nil {
		client, err := ldapconn.New(cfg.DirectoryConfig(log))
		if err != nil {
			return nil, err
		}
		dir = client
	}
	allow := make(map[string]string, len(cfg.LDAP.AllowedAttributes))
	for _, a := range cfg.LDAP.AllowedAttributes {
		allow[strings.ToLower(a)] = a
	}
	if dropped := cfg.DroppedSecretAttributes(); len(dropped) > 0 {
		// Attribute names only (they are not secret); never values.
		log.Warn("bridge_config_secret_attribute_dropped", "count", len(dropped), "names", dropped)
	}
	version := deps.Version
	if version == "" {
		version = "dev"
	}
	s := &Server{cfg: cfg, log: log, version: version, dir: dir, auth: auth, allow: allow, now: now, report: report, keys: deps.Keys, refs: deps.AccountRefs, signer: deps.ResponseKeys}
	if cd, ok := dir.(ldapconn.CredentialDirectory); ok {
		s.cred = cd
	}
	s.gate = newRateGate(cfg.Auth.MaxConcurrent, cfg.Auth.RatePerMinute, now)
	s.throttle = newFailureThrottle(time.Duration(cfg.Auth.FailureWindow), now)
	s.policy.state = PolicyUnknown
	return s, nil
}

// OpenCursors reports the directory client's open paged searches (0 when
// the directory does not track them).
func (s *Server) OpenCursors() int {
	if c, ok := s.dir.(interface{ OpenCursors() int }); ok {
		return c.OpenCursors()
	}
	return 0
}

// Handler returns the bridge HTTP handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

// Serve listens on the configured loopback address and serves until ctx is
// cancelled, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("bridge: listen: %w", err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves on ln, which must be a loopback TCP listener.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		_ = ln.Close()
		return errors.New("bridge: refusing to serve on a non-loopback address")
	}
	op := time.Duration(s.cfg.Timeouts.Operation)
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      2*op + time.Duration(s.cfg.Timeouts.Dial) + time.Duration(s.cfg.Timeouts.TLSHandshake) + 10*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	s.log.Info("bridge_listening", "listen", addr.String(), "ldap_tls", s.cfg.LDAP.tlsMode)
	select {
	case err := <-errCh:
		s.closeDirectory()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("bridge: serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		// Stop accepting and drain in-flight requests first, then close the
		// open paged searches and their LDAP connections.
		err := srv.Shutdown(shutdownCtx)
		s.closeDirectory()
		s.log.Info("bridge_stopped")
		return err
	}
}

// Close closes the bridge's directory client: every open paged search and
// its LDAP connection. Serve calls it on shutdown; it is safe to call again.
func (s *Server) Close() error {
	s.closeDirectory()
	return nil
}

func (s *Server) closeDirectory() {
	if err := s.dir.Close(); err != nil {
		s.log.Warn("bridge_directory_close_failed", "error", err.Error())
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	reqID := r.Header.Get("X-Request-Id")
	if !requestIDPattern.MatchString(reqID) {
		reqID = newRequestID()
	}
	w.Header().Set("X-Request-Id", reqID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	log := s.log.With("request_id", reqID)

	var handler func(context.Context, http.ResponseWriter, *slog.Logger, string, *reqauth.Verified)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == routeHealth:
		handler = s.handleHealth
	case r.Method == http.MethodPost && r.URL.Path == routeSearch:
		handler = s.handleSearch
	case r.Method == http.MethodPost && r.URL.Path == routeVerify:
		handler = s.handleVerify
	case r.Method == http.MethodPost && r.URL.Path == routeResolve:
		handler = s.handleResolveGroups
	}
	if handler == nil {
		writeError(rec, http.StatusNotFound, "not_found", reqID)
	} else if verified, err := s.auth.Verify(r.Context(), r); err != nil {
		reason := "unknown"
		var ae *reqauth.Error
		if errors.As(err, &ae) {
			reason = ae.Reason
		}
		log.Warn("bridge_auth_denied", "reason", reason, "path", r.URL.Path)
		s.report.BridgeAuth(false, reason)
		writeError(rec, http.StatusUnauthorized, "unauthorized", reqID)
	} else {
		s.report.BridgeAuth(true, "")
		log = log.With("jti", verified.JTI, "kid", verified.KeyID)
		s.serveSigned(rec, log, reqID, verified, func(w http.ResponseWriter) { handler(r.Context(), w, log, reqID, verified) })
	}
	log.Info("bridge_request",
		"method", r.Method,
		"path", r.URL.Path,
		"status", rec.status,
		"duration_ms", s.now().Sub(start).Milliseconds(),
	)
}

func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type errorBody struct {
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

func writeError(w http.ResponseWriter, status int, code, reqID string) {
	writeJSON(w, status, errorBody{Error: code, RequestID: reqID})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		b = []byte(`{"error":"internal_error"}`)
	}
	writeRaw(w, status, b)
}

func writeRaw(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

type healthResponse struct {
	Status        string     `json:"status"`
	BridgeVersion string     `json:"bridge_version"`
	LDAP          healthLDAP `json:"ldap"`
}

type healthLDAP struct {
	Reachable  bool   `json:"reachable"`
	TLS        string `json:"tls"`
	ServerName string `json:"server_name"`
}

func (s *Server) handleHealth(ctx context.Context, w http.ResponseWriter, log *slog.Logger, _ string, _ *reqauth.Verified) {
	resp := healthResponse{
		Status:        "ok",
		BridgeVersion: s.version,
		LDAP: healthLDAP{
			Reachable:  true,
			TLS:        s.cfg.LDAP.tlsMode,
			ServerName: s.cfg.LDAP.serverName,
		},
	}
	errKind := ""
	if err := s.dir.Ping(ctx); err != nil {
		errKind = errorKind(err)
		log.Warn("bridge_health_degraded", "error_kind", errKind)
		resp.Status = "degraded"
		resp.LDAP.Reachable = false
	}
	if ctx.Err() == nil { // a caller that went away says nothing about the directory
		s.report.BridgeLDAPHealth(resp.LDAP.Reachable, errKind)
	}
	writeJSON(w, http.StatusOK, resp)
}

// errorKind maps ldapconn errors to a stable log field without echoing
// server text that might carry DNs.
func errorKind(err error) string {
	switch {
	case errors.Is(err, ldapconn.ErrBindFailed):
		return "bind_failed"
	case errors.Is(err, ldapconn.ErrResultTooLarge):
		return "result_too_large"
	case errors.Is(err, ldapconn.ErrCursorExpired):
		return "cursor_expired"
	case errors.Is(err, ldapconn.ErrCursorMismatch):
		return "cursor_mismatch"
	case errors.Is(err, ldapconn.ErrCursorBusy):
		return "cursor_busy"
	case errors.Is(err, ldapconn.ErrTooManyCursors):
		return "too_many_cursors"
	case errors.Is(err, ldapconn.ErrSearchFailed):
		return "search_failed"
	case errors.Is(err, ldapconn.ErrUnavailable):
		return "unavailable"
	default:
		return "other"
	}
}

// bufferedResponse holds an authenticated handler's response so it can be
// signed over the exact status and body before anything is sent. Headers go
// straight to the real writer's header map (nothing is sent until flush).
// The bridge never streams: every handler writes one complete JSON body.
type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

// serveSigned runs an authenticated handler. With a signer, the response
// is buffered, signed (respkey.Header) and then sent; this is the one place
// responses are signed, so no handler can forget it. A response that
// cannot be signed is replaced by an unsigned 500, which the Worker
// refuses like any unsigned answer.
func (s *Server) serveSigned(w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified, h func(http.ResponseWriter)) {
	if s.signer == nil {
		h(w)
		return
	}
	buf := &bufferedResponse{header: w.Header()}
	h(buf)
	if buf.status == 0 {
		buf.status = http.StatusOK
	}
	body := buf.body.Bytes()
	sig, err := s.signer.Sign(verified.JTI, buf.status, body)
	if err != nil {
		log.Error("bridge_response_sign_failed", "error_kind", "sign")
		w.Header().Del(respkey.Header)
		writeError(w, http.StatusInternalServerError, "internal_error", reqID)
		return
	}
	w.Header().Set(respkey.Header, sig)
	w.WriteHeader(buf.status)
	_, _ = w.Write(body)
}
