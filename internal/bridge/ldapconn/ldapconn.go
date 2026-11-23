// Package ldapconn is the directory bridge's LDAP client. Every connection is
// encrypted before any bind or search: LDAPS dials TLS directly, and ldap://
// issues StartTLS as the very first operation. There is no cleartext mode and
// no way to skip certificate verification.
//
// A single-page search uses a fresh connection that is closed when the page
// is delivered. A search with more pages keeps its connection open behind an
// opaque bridge cursor (see cursor.go): Active Directory binds the RFC 2696
// paging cookie to the connection that issued it, so every page of one
// search must be read on the same connection.
package ldapconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// TLS modes.
const (
	ModeLDAPS    = "ldaps"
	ModeStartTLS = "starttls"
)

// Scope is an LDAP search scope.
type Scope int

// Search scopes.
const (
	ScopeBase Scope = iota
	ScopeOne
	ScopeSub
)

// Cursor table defaults.
const (
	DefaultMaxCursors    = 32
	DefaultCursorIdleTTL = 60 * time.Second
)

// Errors returned to callers. Detail stays in logs.
var (
	ErrUnavailable    = errors.New("ldapconn: directory unavailable")
	ErrBindFailed     = errors.New("ldapconn: service account bind failed")
	ErrSearchFailed   = errors.New("ldapconn: search failed")
	ErrResultTooLarge = errors.New("ldapconn: result exceeds limits")
	// ErrCursorExpired: the cursor is unknown, idle past its TTL, or its
	// connection was closed. The caller restarts the search.
	ErrCursorExpired = errors.New("ldapconn: paging cursor expired")
	// ErrCursorMismatch: the cursor belongs to a different query.
	ErrCursorMismatch = errors.New("ldapconn: paging cursor does not match the query")
	// ErrCursorBusy: another request is reading the same cursor.
	ErrCursorBusy = errors.New("ldapconn: paging cursor is in use")
	// ErrTooManyCursors: the cursor table is full; retry later.
	ErrTooManyCursors = errors.New("ldapconn: too many open paged searches")
)

// SearchRequest is one page of a paged search.
type SearchRequest struct {
	BaseDN     string
	Scope      Scope
	Filter     string
	Attributes []string
	PageSize   uint32
	// Cursor is the opaque bridge cursor from the previous page ("" for the
	// first page). It is valid only with the same BaseDN, Scope, Filter,
	// Attributes and PageSize.
	Cursor string
	// MaxEntries and MaxBytes bound the page; exceeding either returns
	// ErrResultTooLarge.
	MaxEntries int
	MaxBytes   int
	// SinglePage reads only the first page and never opens a cursor: the
	// connection is closed and SearchResult.More reports whether the server
	// had more. Diagnostic tools (the local console, the directory CLI) use
	// it so they never hold a paged search open.
	SinglePage bool
}

// Attribute is one attribute as returned by the server.
type Attribute struct {
	Name   string
	Values [][]byte
}

// Entry is one search result entry.
type Entry struct {
	DN         string
	Attributes []Attribute
}

// SearchResult is one page of results plus the cursor for the next page
// ("" when the search is complete).
type SearchResult struct {
	Entries []Entry
	Cursor  string
	// More is set instead of Cursor for a SinglePage search that had more
	// pages.
	More bool
}

// Directory is the set of LDAP operations the bridge handlers use.
type Directory interface {
	// Ping binds with the service account and reads the rootDSE.
	Ping(ctx context.Context) error
	// Search binds with the service account and returns one page.
	Search(ctx context.Context, req SearchRequest) (*SearchResult, error)
	// Close closes every open paged search and its connection. Later
	// continuations fail with ErrCursorExpired.
	Close() error
}

// Config configures Client.
type Config struct {
	// Address is host:port.
	Address string
	// Mode is ModeLDAPS or ModeStartTLS.
	Mode string
	// ServerName is used for certificate hostname verification.
	ServerName string
	// RootCAs verifies the directory certificate; nil means system roots.
	RootCAs          *x509.CertPool
	BindDN           string
	BindPassword     string
	DialTimeout      time.Duration
	TLSTimeout       time.Duration
	OperationTimeout time.Duration
	// ConnectAttempts bounds reconnects on network failure (default 3).
	ConnectAttempts int
	// MaxCursors bounds open paged searches (default 32).
	MaxCursors int
	// CursorIdleTTL closes a paged search unused for this long (default 60 s).
	CursorIdleTTL time.Duration
	Logger        *slog.Logger
}

// Client implements Directory.
type Client struct {
	cfg     Config
	log     *slog.Logger
	cursors *cursorTable

	stopJanitor chan struct{}
	janitor     sync.WaitGroup
	closeOnce   sync.Once
}

// New validates cfg and returns a Client. It does not connect. It starts a
// background sweeper for idle cursors; call Close to stop it.
func New(cfg Config) (*Client, error) {
	if cfg.Mode != ModeLDAPS && cfg.Mode != ModeStartTLS {
		return nil, errors.New("ldapconn: mode must be ldaps or starttls")
	}
	if cfg.Address == "" || cfg.ServerName == "" {
		return nil, errors.New("ldapconn: address and server name are required")
	}
	if cfg.BindDN == "" || cfg.BindPassword == "" {
		return nil, errors.New("ldapconn: bind DN and a non-empty bind password are required")
	}
	if cfg.DialTimeout <= 0 || cfg.TLSTimeout <= 0 || cfg.OperationTimeout <= 0 {
		return nil, errors.New("ldapconn: timeouts must be positive")
	}
	if cfg.ConnectAttempts <= 0 {
		cfg.ConnectAttempts = 3
	}
	if cfg.MaxCursors <= 0 {
		cfg.MaxCursors = DefaultMaxCursors
	}
	if cfg.CursorIdleTTL <= 0 {
		cfg.CursorIdleTTL = DefaultCursorIdleTTL
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Client{
		cfg:         cfg,
		log:         log,
		cursors:     newCursorTable(cfg.MaxCursors, cfg.CursorIdleTTL, time.Now),
		stopJanitor: make(chan struct{}),
	}
	c.janitor.Add(1)
	go c.sweepLoop()
	return c, nil
}

// Close implements Directory. It is safe to call more than once.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		close(c.stopJanitor)
		c.janitor.Wait()
		if n := c.cursors.closeAll(); n > 0 {
			c.log.Info("bridge_cursors_closed", "count", n)
		}
	})
	return nil
}

func (c *Client) sweepLoop() {
	defer c.janitor.Done()
	interval := max(c.cfg.CursorIdleTTL/2, 10*time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopJanitor:
			return
		case <-ticker.C:
			if n := c.cursors.sweep(); n > 0 {
				c.log.Info("bridge_cursors_expired", "count", n)
			}
		}
	}
}

func tlsConfig(cfg Config) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    cfg.RootCAs,
		ServerName: cfg.ServerName,
	}
}

// OpenCursors reports the number of open paged searches.
func (c *Client) OpenCursors() int { return c.cursors.open() }

// TLSInfo describes the directory's TLS session and leaf certificate.
type TLSInfo struct {
	Version  string
	Subject  string
	Issuer   string
	NotAfter time.Time
}

// ProbeTLS connects once (no retry, no bind) the way the client does, with
// LDAPS or StartTLS and full certificate verification, and reports the
// negotiated TLS version and the server certificate. It needs no bind
// credentials. It is for diagnostics.
func ProbeTLS(ctx context.Context, cfg Config) (*TLSInfo, error) {
	if cfg.Mode != ModeLDAPS && cfg.Mode != ModeStartTLS {
		return nil, errors.New("ldapconn: mode must be ldaps or starttls")
	}
	if cfg.Address == "" || cfg.ServerName == "" {
		return nil, errors.New("ldapconn: address and server name are required")
	}
	if cfg.DialTimeout <= 0 || cfg.TLSTimeout <= 0 || cfg.OperationTimeout <= 0 {
		return nil, errors.New("ldapconn: timeouts must be positive")
	}
	conn, err := dialConn(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state, ok := conn.TLSConnectionState()
	if !ok || len(state.PeerCertificates) == 0 {
		return nil, errors.New("ldapconn: no TLS session")
	}
	leaf := state.PeerCertificates[0]
	return &TLSInfo{
		Version:  tls.VersionName(state.Version),
		Subject:  leaf.Subject.String(),
		Issuer:   leaf.Issuer.String(),
		NotAfter: leaf.NotAfter,
	}, nil
}

// ReadBase binds with the service account and reads baseDN itself (scope
// base, no attributes). A rejected bind is ErrBindFailed, a connection or
// other bind failure ErrUnavailable, and a failed read ErrSearchFailed. It is
// for diagnostics; like every bind here it is not retried.
func (c *Client) ReadBase(ctx context.Context, baseDN string) error {
	ctx, cancel := context.WithTimeout(ctx, c.connectBudget()+c.cfg.OperationTimeout)
	defer cancel()
	conn, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req := ldap.NewSearchRequest(baseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		max(1, int(c.cfg.OperationTimeout/time.Second)), false, "(objectClass=*)", []string{"1.1"}, nil)
	if _, err := conn.Search(req); err != nil {
		c.log.Warn("bridge_ldap_base_read_failed", "ldap_result_code", ldapResultCode(err))
		return fmt.Errorf("%w: base read: %w", ErrSearchFailed, err)
	}
	return nil
}

// connect dials, establishes TLS, and returns a started connection. It does
// not bind. Network failures are retried with bounded backoff and jitter.
func (c *Client) connect(ctx context.Context) (*ldap.Conn, error) {
	backoff := 100 * time.Millisecond
	var lastErr error
	for attempt := 1; attempt <= c.cfg.ConnectAttempts; attempt++ {
		conn, err := c.connectOnce(ctx)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		c.log.Warn("bridge_ldap_connect_failed", "attempt", attempt, "mode", c.cfg.Mode, "error", err.Error())
		// A certificate the configured CA does not trust will not start
		// verifying on a retry; fail now.
		var certErr *tls.CertificateVerificationError
		if attempt == c.cfg.ConnectAttempts || errors.As(err, &certErr) {
			break
		}
		// Full backoff plus up to 50% jitter, capped at 2s.
		wait := backoff + time.Duration(rand.Int64N(int64(backoff/2)+1))
		backoff = min(backoff*2, 2*time.Second)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
		case <-time.After(wait):
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrUnavailable, lastErr)
}

func (c *Client) connectOnce(ctx context.Context) (*ldap.Conn, error) {
	return dialConn(ctx, c.cfg)
}

// dialConn dials cfg.Address and establishes TLS (LDAPS or StartTLS). It
// does not bind and uses no credentials.
func dialConn(ctx context.Context, cfg Config) (*ldap.Conn, error) {
	dialer := &net.Dialer{Timeout: cfg.DialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	switch cfg.Mode {
	case ModeLDAPS:
		hctx, cancel := context.WithTimeout(ctx, cfg.TLSTimeout)
		defer cancel()
		tconn := tls.Client(raw, tlsConfig(cfg))
		if err := tconn.HandshakeContext(hctx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		conn := ldap.NewConn(tconn, true)
		conn.Start()
		conn.SetTimeout(cfg.OperationTimeout)
		return conn, nil
	case ModeStartTLS:
		// StartTLS is the first and only cleartext exchange. The deadline
		// bounds both the extended operation and the handshake.
		if err := raw.SetDeadline(time.Now().Add(cfg.OperationTimeout + cfg.TLSTimeout)); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("set deadline: %w", err)
		}
		conn := ldap.NewConn(raw, false)
		conn.Start()
		conn.SetTimeout(cfg.OperationTimeout)
		if err := conn.StartTLS(tlsConfig(cfg)); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("starttls: %w", err)
		}
		if _, ok := conn.TLSConnectionState(); !ok {
			_ = conn.Close()
			return nil, errors.New("starttls: connection is not encrypted")
		}
		if err := raw.SetDeadline(time.Time{}); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("clear deadline: %w", err)
		}
		return conn, nil
	default:
		_ = raw.Close()
		return nil, errors.New("unsupported mode")
	}
}

// open connects and binds with the service account. ctx bounds only the
// connect and bind; the returned connection outlives it and the caller must
// close it. Bind failures are not retried: retrying a rejected password can
// lock the service account.
func (c *Client) open(ctx context.Context) (*ldap.Conn, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	bindErr := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword)
	if !stop() {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
	if bindErr != nil {
		_ = conn.Close()
		code := ldapResultCode(bindErr)
		c.log.Warn("bridge_ldap_bind_failed", "ldap_result_code", code)
		if code == ldap.LDAPResultInvalidCredentials || code == ldap.LDAPResultInappropriateAuthentication {
			return nil, ErrBindFailed
		}
		return nil, fmt.Errorf("%w: bind: %w", ErrUnavailable, bindErr)
	}
	return conn, nil
}

func (c *Client) connectBudget() time.Duration {
	return c.cfg.DialTimeout + c.cfg.TLSTimeout + c.cfg.OperationTimeout
}

// Ping implements Directory.
func (c *Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.connectBudget()+c.cfg.OperationTimeout)
	defer cancel()
	conn, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		max(1, int(c.cfg.OperationTimeout/time.Second)), false, "(objectClass=*)", []string{"supportedLDAPVersion"}, nil)
	if _, err := conn.Search(req); err != nil {
		c.log.Warn("bridge_ldap_rootdse_failed", "ldap_result_code", ldapResultCode(err))
		return fmt.Errorf("%w: rootDSE: %w", ErrUnavailable, err)
	}
	return nil
}

// RootDSE binds with the service account on a connection of its own, reads
// the named rootDSE attributes (no paging control), and closes the
// connection.
func (c *Client) RootDSE(ctx context.Context, attrs []string) (Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, c.connectBudget()+c.cfg.OperationTimeout)
	defer cancel()
	conn, err := c.open(ctx)
	if err != nil {
		return Entry{}, err
	}
	defer conn.Close()
	return (&session{c: c, conn: conn}).RootDSE(ctx, attrs)
}

// Search implements Directory. Without a cursor it opens a connection and
// reads the first page; if the server reports more pages the connection is
// kept behind a new cursor. With a cursor it reads the next page on that
// cursor's connection. The connection is closed after the last page and on
// any error.
func (c *Client) Search(ctx context.Context, req SearchRequest) (*SearchResult, error) {
	if req.SinglePage && req.Cursor != "" {
		return nil, ErrCursorMismatch
	}
	if req.Cursor != "" {
		return c.continueSearch(ctx, req)
	}
	ctx, cancel := context.WithTimeout(ctx, c.connectBudget()+c.cfg.OperationTimeout)
	defer cancel()
	conn, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	res, cookie, err := c.page(ctx, conn, req, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if len(cookie) == 0 || req.SinglePage {
		_ = conn.Close()
		res.More = len(cookie) > 0
		return res, nil
	}
	id, err := c.cursors.add(conn, fingerprint(req), cookie)
	if err != nil {
		_ = conn.Close()
		c.log.Warn("bridge_cursor_refused", "error_kind", cursorErrKind(err))
		return nil, err
	}
	res.Cursor = id
	return res, nil
}

func (c *Client) continueSearch(ctx context.Context, req SearchRequest) (*SearchResult, error) {
	e, err := c.cursors.acquire(req.Cursor, fingerprint(req))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.OperationTimeout+time.Second)
	defer cancel()
	res, cookie, err := c.page(ctx, e.conn, req, e.cookie)
	if err != nil {
		c.cursors.drop(req.Cursor, e)
		return nil, err
	}
	if len(cookie) == 0 {
		c.cursors.drop(req.Cursor, e)
		return res, nil
	}
	if err := c.cursors.release(req.Cursor, e, cookie); err != nil {
		return nil, err
	}
	res.Cursor = req.Cursor
	return res, nil
}

// page reads one page on conn. It returns the server's paging cookie (empty
// when the search is complete). Cancelling ctx closes conn.
func (c *Client) page(ctx context.Context, conn *ldap.Conn, req SearchRequest, cookie []byte) (*SearchResult, []byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	scope := ldap.ScopeWholeSubtree
	switch req.Scope {
	case ScopeBase:
		scope = ldap.ScopeBaseObject
	case ScopeOne:
		scope = ldap.ScopeSingleLevel
	}
	paging := ldap.NewControlPaging(req.PageSize)
	paging.SetCookie(cookie)
	sr := ldap.NewSearchRequest(req.BaseDN, scope, ldap.NeverDerefAliases, 0,
		max(1, int(c.cfg.OperationTimeout/time.Second)), false, req.Filter, req.Attributes,
		[]ldap.Control{paging})

	opCtx, opCancel := context.WithTimeout(ctx, c.cfg.OperationTimeout)
	defer opCancel()
	resp := conn.SearchAsync(opCtx, sr, 16)
	out := &SearchResult{}
	size := 0
	var controls []ldap.Control
	for resp.Next() {
		if e := resp.Entry(); e != nil {
			entry := Entry{DN: e.DN}
			size += len(e.DN)
			for _, a := range e.Attributes {
				entry.Attributes = append(entry.Attributes, Attribute{Name: a.Name, Values: a.ByteValues})
				size += len(a.Name)
				for _, v := range a.ByteValues {
					size += len(v)
				}
			}
			out.Entries = append(out.Entries, entry)
			if (req.MaxEntries > 0 && len(out.Entries) > req.MaxEntries) || (req.MaxBytes > 0 && size > req.MaxBytes) {
				return nil, nil, ErrResultTooLarge
			}
		}
		if ctrls := resp.Controls(); len(ctrls) > 0 {
			controls = ctrls
		}
	}
	if err := resp.Err(); err != nil {
		c.log.Warn("bridge_ldap_search_failed", "ldap_result_code", ldapResultCode(err))
		if ldapResultCode(err) == ldap.LDAPResultSizeLimitExceeded {
			return nil, nil, ErrResultTooLarge
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrSearchFailed, err)
	}
	if err := opCtx.Err(); err != nil {
		c.log.Warn("bridge_ldap_search_timeout")
		return nil, nil, fmt.Errorf("%w: %w", ErrSearchFailed, err)
	}
	var next []byte
	if p, ok := ldap.FindControl(controls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok && len(p.Cookie) > 0 {
		next = append([]byte(nil), p.Cookie...)
	}
	return out, next, nil
}

func ldapResultCode(err error) uint16 {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode
	}
	return 0
}

func cursorErrKind(err error) string {
	switch {
	case errors.Is(err, ErrTooManyCursors):
		return "too_many_cursors"
	case errors.Is(err, ErrCursorExpired):
		return "cursor_expired"
	default:
		return "other"
	}
}
