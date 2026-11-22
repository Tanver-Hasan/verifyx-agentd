// Package ldapconn is the directory bridge's LDAP client. Every connection is
// encrypted before any bind or search: LDAPS dials TLS directly, and ldap://
// issues StartTLS as the very first operation. There is no cleartext mode and
// no way to skip certificate verification.
//
// The skeleton opens one connection per operation behind the Directory
// interface so a pool can replace it later without touching handlers.
package ldapconn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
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

// Errors returned to callers. Detail stays in logs.
var (
	ErrUnavailable    = errors.New("ldapconn: directory unavailable")
	ErrBindFailed     = errors.New("ldapconn: service account bind failed")
	ErrSearchFailed   = errors.New("ldapconn: search failed")
	ErrResultTooLarge = errors.New("ldapconn: result exceeds limits")
	ErrInvalidCookie  = errors.New("ldapconn: invalid paging cookie")
)

// SearchRequest is one page of a paged search.
type SearchRequest struct {
	BaseDN     string
	Scope      Scope
	Filter     string
	Attributes []string
	PageSize   uint32
	// Cookie is the opaque RFC 2696 cookie from the previous page (nil for
	// the first page).
	Cookie []byte
	// MaxEntries and MaxBytes bound the page; exceeding either returns
	// ErrResultTooLarge.
	MaxEntries int
	MaxBytes   int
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

// SearchResult is one page of results plus the cookie for the next page
// (empty when the search is complete).
type SearchResult struct {
	Entries []Entry
	Cookie  []byte
}

// Directory is the set of LDAP operations the bridge handlers use.
type Directory interface {
	// Ping binds with the service account and reads the rootDSE.
	Ping(ctx context.Context) error
	// Search binds with the service account and returns one page.
	Search(ctx context.Context, req SearchRequest) (*SearchResult, error)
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
	Logger          *slog.Logger
}

// Client implements Directory with one connection per call.
type Client struct {
	cfg Config
	log *slog.Logger
}

// New validates cfg and returns a Client. It does not connect.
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
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Client{cfg: cfg, log: log}, nil
}

func (c *Client) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    c.cfg.RootCAs,
		ServerName: c.cfg.ServerName,
	}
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
	dialer := &net.Dialer{Timeout: c.cfg.DialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", c.cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	switch c.cfg.Mode {
	case ModeLDAPS:
		hctx, cancel := context.WithTimeout(ctx, c.cfg.TLSTimeout)
		defer cancel()
		tconn := tls.Client(raw, c.tlsConfig())
		if err := tconn.HandshakeContext(hctx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		conn := ldap.NewConn(tconn, true)
		conn.Start()
		conn.SetTimeout(c.cfg.OperationTimeout)
		return conn, nil
	case ModeStartTLS:
		// StartTLS is the first and only cleartext exchange. The deadline
		// bounds both the extended operation and the handshake.
		if err := raw.SetDeadline(time.Now().Add(c.cfg.OperationTimeout + c.cfg.TLSTimeout)); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("set deadline: %w", err)
		}
		conn := ldap.NewConn(raw, false)
		conn.Start()
		conn.SetTimeout(c.cfg.OperationTimeout)
		if err := conn.StartTLS(c.tlsConfig()); err != nil {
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

// open connects and binds with the service account. Bind failures are not
// retried: retrying a rejected password can lock the service account.
func (c *Client) open(ctx context.Context) (*ldap.Conn, func(), error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closeFn := func() {
		stop()
		_ = conn.Close()
	}
	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		closeFn()
		code := ldapResultCode(err)
		c.log.Warn("bridge_ldap_bind_failed", "ldap_result_code", code)
		if code == ldap.LDAPResultInvalidCredentials || code == ldap.LDAPResultInappropriateAuthentication {
			return nil, nil, ErrBindFailed
		}
		return nil, nil, fmt.Errorf("%w: bind: %w", ErrUnavailable, err)
	}
	return conn, closeFn, nil
}

// Ping implements Directory.
func (c *Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout+c.cfg.TLSTimeout+2*c.cfg.OperationTimeout)
	defer cancel()
	conn, closeFn, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		int(c.cfg.OperationTimeout/time.Second), false, "(objectClass=*)", []string{"supportedLDAPVersion"}, nil)
	if _, err := conn.Search(req); err != nil {
		c.log.Warn("bridge_ldap_rootdse_failed", "ldap_result_code", ldapResultCode(err))
		return fmt.Errorf("%w: rootDSE: %w", ErrUnavailable, err)
	}
	return nil
}

// Search implements Directory.
func (c *Client) Search(ctx context.Context, req SearchRequest) (*SearchResult, error) {
	if len(req.Cookie) > MaxCookieBytes {
		return nil, ErrInvalidCookie
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout+c.cfg.TLSTimeout+2*c.cfg.OperationTimeout)
	defer cancel()
	conn, closeFn, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	defer closeFn()

	scope := ldap.ScopeWholeSubtree
	switch req.Scope {
	case ScopeBase:
		scope = ldap.ScopeBaseObject
	case ScopeOne:
		scope = ldap.ScopeSingleLevel
	}
	paging := ldap.NewControlPaging(req.PageSize)
	paging.SetCookie(req.Cookie)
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
				return nil, ErrResultTooLarge
			}
		}
		if ctrls := resp.Controls(); len(ctrls) > 0 {
			controls = ctrls
		}
	}
	if err := resp.Err(); err != nil {
		c.log.Warn("bridge_ldap_search_failed", "ldap_result_code", ldapResultCode(err))
		if ldapResultCode(err) == ldap.LDAPResultSizeLimitExceeded {
			return nil, ErrResultTooLarge
		}
		return nil, fmt.Errorf("%w: %w", ErrSearchFailed, err)
	}
	if err := opCtx.Err(); err != nil {
		c.log.Warn("bridge_ldap_search_timeout")
		return nil, fmt.Errorf("%w: %w", ErrSearchFailed, err)
	}
	if p, ok := ldap.FindControl(controls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok && len(p.Cookie) > 0 {
		out.Cookie = append([]byte(nil), p.Cookie...)
	}
	return out, nil
}

// MaxCookieBytes caps the paging cookie accepted from callers.
const MaxCookieBytes = 4096

func ldapResultCode(err error) uint16 {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode
	}
	return 0
}

// EncodeCookie returns the opaque wire form of a paging cookie.
func EncodeCookie(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// DecodeCookie parses the opaque wire form of a paging cookie.
func DecodeCookie(s string) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(MaxCookieBytes) {
		return nil, ErrInvalidCookie
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, ErrInvalidCookie
	}
	return b, nil
}
