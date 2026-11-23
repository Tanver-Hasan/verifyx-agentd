// Package statusapi is the running agent's local status listener and the
// client the status and bundle commands use to read it.
//
// The listener is loopback-only and separate from the directory bridge (its
// own listener and handler; it never serves /v1/*, and the bridge never
// serves these paths). Any local account can connect to a loopback port, so:
//
//	GET /healthz  200 "ok" when the process is up and its loops are alive
//	              (supervisor, heartbeat, route sync: see status.Registry.Live);
//	              503 "unavailable" when one is stuck. No detail, no auth.
//	              This is liveness ("restart me"), not readiness.
//	GET /readyz   200 when overall is "ok", else 503; the body is only
//	              {"state": ..., "reasons": [...]}. No auth.
//	GET /status   the full status.Snapshot. Requires the bearer token.
//	GET /events   {"events": [...]}: the event ring. Requires the token.
//	GET /debug/transport  {"lines": [...]}: the connector transport's raw
//	              output, kept only when the agent runs at the debug log level
//	              (status.Registry.TransportDebugLines). Requires the token.
//
// The token is 256 random bits generated at every start and written with
// the listener address to status.token beside the state file (mode 0600;
// on Windows the file inherits the state directory's ACL). Only an account
// that can read the state directory can therefore read /status. The server
// compares SHA-256 digests in constant time and never logs the token.
//
// Every request must carry a Host header of exactly 127.0.0.1:<port>,
// [::1]:<port> or localhost:<port> (DNS-rebinding defence); only GET is
// allowed (405 otherwise); responses carry Cache-Control: no-store and no
// CORS headers.
package statusapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// Defaults and paths.
const (
	DefaultListen = "127.0.0.1:7393"
	TokenFileName = "status.token"

	PathHealthz        = "/healthz"
	PathReadyz         = "/readyz"
	PathStatus         = "/status"
	PathEvents         = "/events"
	PathTransportDebug = "/debug/transport"

	shutdownTimeout = 5 * time.Second
)

// Source provides what the listener serves. *status.Registry implements it.
type Source interface {
	Snapshot() status.Snapshot
	Events() []status.Event
}

// TransportDebug is implemented by a Source (*status.Registry) that keeps
// the transport's raw output at the debug log level.
type TransportDebug interface {
	TransportDebugLines() []string
}

// Liveness is implemented by a Source (*status.Registry) that tracks its
// loops. /healthz answers 503 when Live is false.
type Liveness interface {
	Live() bool
}

// Credentials is the content of status.token.
type Credentials struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

// Listen validates addr as loopback, listens, and checks that the bound
// address really is loopback ("localhost" is resolved here).
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := loopback.ValidateListen(addr); err != nil {
		return nil, fmt.Errorf("status listener: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("status listener: %w", err)
	}
	if !loopback.IsLoopbackAddr(ln.Addr()) {
		_ = ln.Close()
		return nil, errors.New("status listener: refusing to serve on a non-loopback address")
	}
	return ln, nil
}

// Server serves the status endpoints on one loopback listener.
type Server struct {
	ln        net.Listener
	src       Source
	log       *slog.Logger
	tokenPath string
	tokenHash [32]byte
	hostOK    func(string) bool
}

// NewServer generates a fresh token, writes status.token into stateDir, and
// returns a server for ln (from Listen). Nothing is served until Serve.
func NewServer(ln net.Listener, stateDir string, src Source, log *slog.Logger) (*Server, error) {
	if !loopback.IsLoopbackAddr(ln.Addr()) {
		return nil, errors.New("status listener: refusing to serve on a non-loopback address")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:]) // crypto/rand.Read never fails (Go 1.24+)
	token := hex.EncodeToString(raw[:])
	addr := ln.Addr().String()
	path := filepath.Join(stateDir, TokenFileName)
	doc, err := json.Marshal(Credentials{Addr: addr, Token: token})
	if err != nil {
		return nil, err
	}
	if err := localfile.WriteOwnerOnly(path, doc); err != nil {
		return nil, fmt.Errorf("status token: %w", err)
	}
	return &Server{
		ln:        ln,
		src:       src,
		log:       log,
		tokenPath: path,
		tokenHash: sha256.Sum256([]byte(token)),
		hostOK:    loopback.HostChecker(addr),
	}, nil
}

// Addr is the listener's address.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// TokenPath is where the credentials file was written.
func (s *Server) TokenPath() string { return s.tokenPath }

// Serve serves until ctx is cancelled, then shuts down and removes the
// credentials file.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(s.ln) }()
	s.log.Info("status listener started", "event", "agentd_status_listening", "listen", s.Addr())
	defer func() { _ = os.Remove(s.tokenPath) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("status listener: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// ServeHTTP implements the routing described in the package comment.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if !s.hostOK(r.Host) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_host"})
		return
	}
	if r.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	switch r.URL.Path {
	case PathHealthz:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		if l, ok := s.src.(Liveness); ok && !l.Live() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("unavailable\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	case PathReadyz:
		o := s.src.Snapshot().Overall
		code := http.StatusOK
		if o.State != status.OverallOK {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, o)
	case PathStatus:
		if s.authorized(r) {
			writeJSON(w, http.StatusOK, s.src.Snapshot())
		} else {
			s.deny(w)
		}
	case PathEvents:
		if s.authorized(r) {
			events := s.src.Events()
			if events == nil {
				events = []status.Event{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"events": events})
		} else {
			s.deny(w)
		}
	case PathTransportDebug:
		if !s.authorized(r) {
			s.deny(w)
			return
		}
		lines := []string{}
		if d, ok := s.src.(TransportDebug); ok {
			lines = append(lines, d.TransportDebugLines()...)
		}
		writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

func (s *Server) authorized(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], s.tokenHash[:]) == 1
}

func (s *Server) deny(w http.ResponseWriter) {
	s.log.Warn("status request denied", "event", "agentd_status_auth_denied")
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code = http.StatusInternalServerError
		b = []byte(`{"error":"internal_error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}
