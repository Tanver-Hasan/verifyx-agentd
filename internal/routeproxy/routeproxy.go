// Package routeproxy is the local forwarding proxy that puts the agent in the
// data path: the connector transport forwards each route to it, and it checks
// every request against the route allow-list (package allowlist) before
// forwarding it to exactly the listed upstream. Off unless
// "run --route-proxy-listen <loopback addr>" is set.
//
// # Which upstream a request asks for
//
// The request names its target in one of two forms:
//
//   - origin-form (what the transport sends): "GET /path HTTP/1.1" with
//     "Host: <upstream host>:<port>". The port is required. The scheme is the
//     listed route's: a host and port are served by one scheme.
//   - absolute-form: "GET http://<host>:<port>/path HTTP/1.1". The scheme,
//     host and port all come from the request line (the Host header is
//     ignored, RFC 9112 section 3.2.2) and all three must match.
//
// A route matches when its upstream's scheme, host and port equal the
// request's. Host names compare case-insensitively, IP literals as IPs; no
// name is resolved for matching. Every kind matches the same way, the
// directory bridge's first_party route included. A route whose upstream is
// not "http(s)://host[:port]" with an optional "/" path (userinfo, a longer
// path, a query or a fragment) is never matched.
//
// # Refusals (403)
//
// Everything that is not forwarded gets 403 with a fixed body; the reason is
// logged and counted, never sent:
//
//	no_list                nothing synced or loaded yet
//	stale                  the control plane has not confirmed the list for longer than MaxAge
//	fail_closed            the list was emptied (revoked, invalid or unreadable)
//	bad_host               the Host (or request-line authority) is not host:port
//	unlisted_host          no route has that host
//	port_not_listed        a route has the host, none has the port
//	scheme_not_listed      a route has the host and port with another scheme
//	ambiguous              origin-form matches routes with different schemes
//	loop                   the route points back at this proxy: its port is the
//	                       proxy's and its host is localhost or a name under it
//	                       (any case, trailing dot or not), a loopback IP, or
//	                       0.0.0.0 or ::
//	connect_not_supported  CONNECT
//	upgrade_not_supported  an Upgrade request (WebSocket, h2c): not proxied yet
//
// # Forwarding
//
// net/http/httputil.ReverseProxy with Rewrite. The outbound request goes to
// the route's upstream URL with the Host header set to the upstream's
// authority as listed. Hop-by-hop headers are removed in both directions
// (Connection and every header it names, Keep-Alive, TE except "trailers",
// Trailer, Transfer-Encoding, Upgrade), and so is every Proxy-* header.
// X-Forwarded-For/-Host/-Proto and Forwarded pass through unchanged: the
// proxy is transparent and adds nothing. Redirects are returned to the
// caller, never followed. The dial is pinned: it refuses any address other
// than the matched route's host:port, never uses an HTTP(S)_PROXY, and has
// connect, TLS handshake and response-header timeouts. After name
// resolution it also refuses a loopback or unspecified IP on the proxy's
// own port (a name that resolves to this proxy): 502, logged with
// error_kind "loop". TLS to an https upstream uses the standard library
// client with the system roots and full verification; there is no option
// to skip it.
//
// # Logs
//
// agentd_route_proxy_refused (reason, method, count; at most one per reason
// every 10 s), agentd_route_proxy_upstream_failed (route, error_kind; rate
// limited the same way) and, at debug, agentd_route_proxy_forwarded (route,
// method, status, duration_ms). Never a header value, path, query, body or
// the Host the caller sent.
package routeproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
)

// DefaultMaxAge is how long the proxy keeps forwarding on a list the control
// plane has not confirmed (20 missed 30-second syncs).
const DefaultMaxAge = 10 * time.Minute

// MinMaxAge and MaxMaxAge bound Config.MaxAge.
const (
	MinMaxAge = time.Minute
	MaxMaxAge = 24 * time.Hour
)

// Timeouts of the outbound side and the listener.
const (
	DialTimeout           = 10 * time.Second
	TLSHandshakeTimeout   = 10 * time.Second
	ResponseHeaderTimeout = 60 * time.Second
	IdleTimeout           = 90 * time.Second
	ReadHeaderTimeout     = 10 * time.Second
	shutdownTimeout       = 10 * time.Second
	logEvery              = 10 * time.Second
)

// Refusal reasons.
const (
	ReasonNoList              = "no_list"
	ReasonStale               = "stale"
	ReasonFailClosed          = "fail_closed"
	ReasonBadHost             = "bad_host"
	ReasonUnlistedHost        = "unlisted_host"
	ReasonPortNotListed       = "port_not_listed"
	ReasonSchemeNotListed     = "scheme_not_listed"
	ReasonAmbiguous           = "ambiguous"
	ReasonLoop                = "loop"
	ReasonConnectNotSupported = "connect_not_supported"
	ReasonUpgradeNotSupported = "upgrade_not_supported"
)

// Request outcomes reported to the Reporter.
const (
	OutcomeForwarded      = "forwarded"
	OutcomeRefused        = "refused"
	OutcomeUpstreamFailed = "upstream_failed"
)

// refusalBody is the only body a refusal carries.
const refusalBody = "forbidden by the agent's route allow-list\n"

// Source is the allow-list. *allowlist.Store implements it.
type Source interface {
	Current() allowlist.View
}

// Reporter receives the proxy's state. *status.Registry implements it.
type Reporter interface {
	// RouteProxyServing records that the listener started (true) or stopped.
	RouteProxyServing(serving bool)
	// RouteProxyRequest counts one request: outcome is an Outcome constant,
	// reason the refusal reason ("" otherwise).
	RouteProxyRequest(outcome, reason string)
}

// Config configures a Server.
type Config struct {
	Routes Source
	// MaxAge is how long an unconfirmed list stays in force (default
	// DefaultMaxAge; must be within [MinMaxAge, MaxMaxAge]).
	MaxAge   time.Duration
	Logger   *slog.Logger
	Reporter Reporter
	// RootCAs replaces the system roots for https upstreams (tests). Nil
	// uses the system roots. Verification is never disabled.
	RootCAs *x509.CertPool
	// Now overrides the clock (tests).
	Now func() time.Time
}

// ValidateMaxAge checks a --route-proxy-max-age value.
func ValidateMaxAge(d time.Duration) error {
	if d < MinMaxAge || d > MaxMaxAge {
		return fmt.Errorf("route proxy max age must be between %s and %s", MinMaxAge, MaxMaxAge)
	}
	return nil
}

// Listen validates addr as loopback, listens, and checks that the bound
// address really is loopback ("localhost" is resolved here).
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := loopback.ValidateListen(addr); err != nil {
		return nil, fmt.Errorf("route proxy: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("route proxy: %w", err)
	}
	if !loopback.IsLoopbackAddr(ln.Addr()) {
		_ = ln.Close()
		return nil, errors.New("route proxy: refusing to serve on a non-loopback address")
	}
	return ln, nil
}

// Server is the route proxy on one loopback listener.
type Server struct {
	ln       net.Listener
	selfPort string
	cfg      Config
	log      *slog.Logger
	now      func() time.Time
	proxy    *httputil.ReverseProxy
	dialer   net.Dialer

	mu      sync.Mutex
	version uint64
	parsed  []target
	cached  bool
	limiter map[string]*logWindow
}

type logWindow struct {
	last  time.Time
	count int
}

// target is one usable route.
type target struct {
	route  string
	scheme string
	host   string // canonical: lower-case name or IP string
	port   string
	url    *url.URL // scheme://authority, no path
	dial   string   // host:port the transport dials
}

type ctxKey struct{}

// New returns a server for ln (from Listen). Nothing is served until Serve.
func New(ln net.Listener, cfg Config) (*Server, error) {
	if !loopback.IsLoopbackAddr(ln.Addr()) {
		return nil, errors.New("route proxy: refusing to serve on a non-loopback address")
	}
	if cfg.Routes == nil {
		return nil, errors.New("route proxy: no route source")
	}
	if cfg.MaxAge == 0 {
		cfg.MaxAge = DefaultMaxAge
	}
	if err := ValidateMaxAge(cfg.MaxAge); err != nil {
		return nil, err
	}
	s := &Server{ln: ln, cfg: cfg, log: cfg.Logger, now: cfg.Now, limiter: map[string]*logWindow{}}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	_, s.selfPort, _ = net.SplitHostPort(ln.Addr().String())
	s.dialer = net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second, ControlContext: s.checkDialLoop}
	tr := &http.Transport{
		Proxy:                 nil, // never through HTTP(S)_PROXY: the dial is pinned to the route
		DialContext:           s.dial,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   TLSHandshakeTimeout,
		ResponseHeaderTimeout: ResponseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       IdleTimeout,
		MaxIdleConnsPerHost:   16,
	}
	if cfg.RootCAs != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: cfg.RootCAs}
	}
	s.proxy = &httputil.ReverseProxy{
		Rewrite:        s.rewrite,
		Transport:      tr,
		ModifyResponse: func(res *http.Response) error { deleteProxyHeaders(res.Header); return nil },
		ErrorHandler:   s.upstreamFailed,
		ErrorLog:       slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	return s, nil
}

// Addr is the listener's address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Handler returns the proxy's HTTP handler.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

// Serve serves until ctx is cancelled, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: ReadHeaderTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(s.ln) }()
	s.report(func(r Reporter) { r.RouteProxyServing(true) })
	defer s.report(func(r Reporter) { r.RouteProxyServing(false) })
	s.log.Info("route proxy listening", "event", "agentd_route_proxy_listening", "listen", s.ln.Addr().String())
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("route proxy: serve: %w", err)
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		err := srv.Shutdown(sctx)
		s.log.Info("route proxy stopped", "event", "agentd_route_proxy_stopped")
		return err
	}
}

func (s *Server) report(f func(Reporter)) {
	if s.cfg.Reporter != nil {
		f(s.cfg.Reporter)
	}
}

// ListState says whether the list in force lets the proxy forward anything:
// allowing is false (and reason one of no_list, stale, fail_closed) when
// every request is refused. syncedAt is when the control plane last
// confirmed the list (zero when never).
func (s *Server) ListState() (allowing bool, reason string, syncedAt time.Time) {
	v := s.cfg.Routes.Current()
	reason = s.listReason(v)
	return reason == "", reason, v.SyncedAt
}

func (s *Server) listReason(v allowlist.View) string {
	switch {
	case v.FailClosedReason != "":
		return ReasonFailClosed
	case v.SyncedAt.IsZero():
		return ReasonNoList
	}
	age := s.now().Sub(v.SyncedAt)
	if age > s.cfg.MaxAge || age < -s.cfg.MaxAge {
		return ReasonStale
	}
	return ""
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := s.now()
	t, reason := s.match(r)
	if reason != "" {
		s.refuse(w, r, reason)
		return
	}
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	s.proxy.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), ctxKey{}, t)))
	if rec.failed {
		return // counted and logged by upstreamFailed
	}
	s.report(func(rp Reporter) { rp.RouteProxyRequest(OutcomeForwarded, "") })
	s.log.Debug("route proxy forwarded", "event", "agentd_route_proxy_forwarded", "route", t.route,
		"method", methodCode(r.Method), "status", rec.status, "duration_ms", s.now().Sub(start).Milliseconds())
}

// match decides the request's route, or why there is none.
func (s *Server) match(r *http.Request) (target, string) {
	if r.Method == http.MethodConnect {
		return target{}, ReasonConnectNotSupported
	}
	if isUpgrade(r.Header) {
		return target{}, ReasonUpgradeNotSupported
	}
	v := s.cfg.Routes.Current()
	if reason := s.listReason(v); reason != "" {
		return target{}, reason
	}
	scheme, authority := "", r.Host
	if r.URL.IsAbs() {
		scheme, authority = strings.ToLower(r.URL.Scheme), r.URL.Host
		if scheme != "http" && scheme != "https" {
			return target{}, ReasonSchemeNotListed
		}
	}
	host, port, ok := parseAuthority(authority)
	if !ok {
		return target{}, ReasonBadHost
	}
	var hostSeen, portSeen bool
	var found []target
	for _, t := range s.targets(v) {
		if t.host != host {
			continue
		}
		hostSeen = true
		if t.port != port {
			continue
		}
		portSeen = true
		if scheme != "" && t.scheme != scheme {
			continue
		}
		found = append(found, t)
	}
	switch {
	case !hostSeen:
		return target{}, ReasonUnlistedHost
	case !portSeen:
		return target{}, ReasonPortNotListed
	case len(found) == 0:
		return target{}, ReasonSchemeNotListed
	}
	for _, t := range found[1:] {
		if t.scheme != found[0].scheme {
			return target{}, ReasonAmbiguous
		}
	}
	t := found[0]
	if t.port == s.selfPort && isLocalHost(t.host) {
		return target{}, ReasonLoop
	}
	return t, ""
}

// targets parses the view's routes, cached per list version.
func (s *Server) targets(v allowlist.View) []target {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached && s.version == v.Version {
		return s.parsed
	}
	out := make([]target, 0, len(v.Routes))
	for _, r := range v.Routes {
		if t, ok := parseUpstream(r); ok {
			out = append(out, t)
		}
	}
	s.parsed, s.version, s.cached = out, v.Version, true
	return out
}

// parseUpstream turns a route's upstream into a target; ok is false for an
// upstream the proxy will not forward to.
func parseUpstream(r allowlist.Route) (target, bool) {
	u, err := url.Parse(r.Upstream)
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return target{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	switch scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return target{}, false
	}
	host, ok := canonicalHost(u.Hostname())
	if !ok || !validPort(port) {
		return target{}, false
	}
	return target{
		route:  r.RouteName,
		scheme: scheme,
		host:   host,
		port:   port,
		url:    &url.URL{Scheme: scheme, Host: u.Host},
		dial:   net.JoinHostPort(u.Hostname(), port),
	}, true
}

// parseAuthority splits host:port strictly; the port is required.
func parseAuthority(a string) (host, port string, ok bool) {
	h, p, err := net.SplitHostPort(a)
	if err != nil || !validPort(p) {
		return "", "", false
	}
	host, ok = canonicalHost(h)
	return host, p, ok
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 || strings.TrimLeft(p, "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// canonicalHost lower-cases a DNS name or normalises an IP literal. Zones,
// empty names and characters outside a host name are refused.
func canonicalHost(h string) (string, bool) {
	if h == "" || len(h) > 253 {
		return "", false
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), true
	}
	for _, c := range h {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		default:
			return "", false
		}
	}
	return strings.ToLower(h), true
}

// isLocalHost reports whether a connection to h reaches this machine, so
// that h on the proxy's port is the proxy itself: "localhost" and every
// name under it (RFC 6761 section 6.3), in any case and with or without
// the trailing dot, a loopback IP (IPv4-mapped included), and the
// unspecified addresses 0.0.0.0 and ::, which connect to this host. A name
// that only resolves to a loopback address is caught at dial time
// (checkDialLoop).
func isLocalHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return isLocalIP(ip)
	}
	return false
}

func isLocalIP(ip net.IP) bool { return ip.IsLoopback() || ip.IsUnspecified() }

func isUpgrade(h http.Header) bool {
	if len(h.Values("Upgrade")) > 0 {
		return true
	}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// forwardedHeaders pass through unchanged (ReverseProxy removes them from
// the outbound request before Rewrite).
var forwardedHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

func (s *Server) rewrite(pr *httputil.ProxyRequest) {
	t, _ := pr.In.Context().Value(ctxKey{}).(target)
	if t.url == nil {
		// Never reached: serveHTTP always sets the target. Point nowhere
		// dialable rather than at the request's own Host.
		pr.Out.URL = &url.URL{Scheme: "http", Host: "invalid.invalid:1"}
		return
	}
	pr.SetURL(t.url)
	for _, h := range forwardedHeaders {
		if v, ok := pr.In.Header[h]; ok {
			pr.Out.Header[h] = append([]string(nil), v...)
		}
	}
	deleteProxyHeaders(pr.Out.Header)
}

// deleteProxyHeaders removes every Proxy-* header (ReverseProxy already
// removes the hop-by-hop set, Proxy-Authorization and Proxy-Authenticate
// among them).
func deleteProxyHeaders(h http.Header) {
	for k := range h {
		if len(k) >= 6 && strings.EqualFold(k[:6], "proxy-") {
			delete(h, k)
		}
	}
}

// errDialRefused is a dial to an address other than the matched route's.
var errDialRefused = errors.New("route proxy: dial address is not the matched route")

// errDialLoop is a dial whose resolved address is this proxy: a local IP
// (loopback or unspecified) on the proxy's port.
var errDialLoop = errors.New("route proxy: upstream address is this proxy")

// checkDialLoop runs for every address the dialer is about to connect to,
// after name resolution: the match-time loop check sees only the listed
// name, this sees the IP it resolved to (a name pointing at 127.0.0.1, or
// a numeric form such as "127.1" a system resolver expands).
func (s *Server) checkDialLoop(_ context.Context, _, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errDialRefused
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errDialRefused
	}
	if port == s.selfPort && isLocalIP(ip) {
		return errDialLoop
	}
	return nil
}

// dial connects only to the matched route's host:port.
func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	t, ok := ctx.Value(ctxKey{}).(target)
	if !ok || t.dial == "" || addr != t.dial {
		return nil, errDialRefused
	}
	return s.dialer.DialContext(ctx, network, addr)
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request, reason string) {
	s.report(func(rp Reporter) { rp.RouteProxyRequest(OutcomeRefused, reason) })
	if n, ok := s.shouldLog("refused:" + reason); ok {
		s.log.Warn("route proxy refused a request", "event", "agentd_route_proxy_refused",
			"reason", reason, "method", methodCode(r.Method), "count", n)
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Connection", "close")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(refusalBody))
}

func (s *Server) upstreamFailed(w http.ResponseWriter, r *http.Request, err error) {
	if rec, ok := w.(*statusRecorder); ok {
		rec.failed = true
	}
	t, _ := r.Context().Value(ctxKey{}).(target)
	s.report(func(rp Reporter) { rp.RouteProxyRequest(OutcomeUpstreamFailed, "") })
	kind := egress.ErrorKind(err)
	switch {
	case errors.Is(err, errDialLoop):
		kind = ReasonLoop
	case errors.Is(err, errDialRefused):
		kind = "dial_refused"
	}
	if n, ok := s.shouldLog("upstream:" + t.route); ok {
		s.log.Warn("route proxy could not reach the upstream", "event", "agentd_route_proxy_upstream_failed",
			"route", t.route, "error_kind", kind, "count", n)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadGateway)
}

// shouldLog rate-limits a log line per key: it returns true at most once per
// logEvery, with the number of occurrences since the last line.
func (s *Server) shouldLog(key string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	lw, ok := s.limiter[key]
	if !ok {
		if len(s.limiter) >= 256 {
			clear(s.limiter)
		}
		lw = &logWindow{}
		s.limiter[key] = lw
	}
	lw.count++
	if !lw.last.IsZero() && now.Sub(lw.last) < logEvery {
		return 0, false
	}
	n := lw.count
	lw.last, lw.count = now, 0
	return n, true
}

// methodCode is the method when it is a standard one, otherwise "other".
func methodCode(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	}
	return "other"
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	failed bool
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush lets streamed responses through.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
