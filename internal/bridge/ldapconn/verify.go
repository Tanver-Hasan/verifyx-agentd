package ldapconn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ErrEmptyCredentials is returned by BindUser for an empty DN or password,
// before any network traffic: an empty password is an RFC 4513 section
// 5.1.2 unauthenticated bind that many servers accept.
var ErrEmptyCredentials = errors.New("ldapconn: empty DN or password")

// BindError is a bind the directory refused. Diagnostic is the server's
// diagnostic message (Active Directory puts its sub-code there, e.g.
// "data 775"); it can carry account details, so it must never be logged or
// returned to a client.
type BindError struct {
	Code       uint16
	Diagnostic string
	// PasswordPolicy is the error of a draft-behera password policy response
	// control the bridge interprets (PPolicyPasswordExpired,
	// PPolicyAccountLocked, PPolicyChangeAfterReset), or "" when the server
	// sent none or another error. A bind the
	// server accepted with changeAfterReset is reported as a BindError with
	// Code 0, because the account may not be used until the password is
	// changed (draft-behera-ldap-password-policy-10 section 8.1.2.2).
	PasswordPolicy string
}

func (e *BindError) Error() string { return fmt.Sprintf("ldapconn: bind refused (result %d)", e.Code) }

// draft-behera password policy response errors the bridge interprets.
const (
	PPolicyPasswordExpired  = "password_expired"
	PPolicyAccountLocked    = "account_locked"
	PPolicyChangeAfterReset = "change_after_reset"
)

// ppolicyName maps the control's error enumeration (draft section 6.2).
func ppolicyName(e int8) string {
	switch e {
	case 0:
		return PPolicyPasswordExpired
	case 1:
		return PPolicyAccountLocked
	case 2:
		return PPolicyChangeAfterReset
	}
	return ""
}

// CredentialDirectory is what credential verification needs from the
// directory client. *Client implements it.
type CredentialDirectory interface {
	// OpenSession binds with the service account and returns the
	// connection for a sequence of reads.
	OpenSession(ctx context.Context) (Session, error)
	// BindUser binds as dn with password on a new connection of its own,
	// then closes it. It never reuses or affects the service account's
	// connection.
	BindUser(ctx context.Context, dn string, password []byte) error
}

// Session is one service-account connection.
type Session interface {
	// RootDSE reads the named rootDSE attributes.
	RootDSE(ctx context.Context, attrs []string) (Entry, error)
	// SearchAll pages through req on this connection and returns at most
	// limit entries; truncated reports that the directory had more.
	SearchAll(ctx context.Context, req SearchRequest, limit int) (entries []Entry, truncated bool, err error)
	Close() error
}

type session struct {
	c    *Client
	conn *ldap.Conn
}

// OpenSession implements CredentialDirectory.
func (c *Client) OpenSession(ctx context.Context) (Session, error) {
	ctx, cancel := context.WithTimeout(ctx, c.connectBudget())
	defer cancel()
	conn, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	return &session{c: c, conn: conn}, nil
}

func (s *session) Close() error { return s.conn.Close() }

func (s *session) RootDSE(ctx context.Context, attrs []string) (Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, s.c.cfg.OperationTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = s.conn.Close() })
	defer stop()
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		max(1, int(s.c.cfg.OperationTimeout/time.Second)), false, "(objectClass=*)", attrs, nil)
	res, err := s.conn.Search(req)
	if err != nil || len(res.Entries) != 1 {
		s.c.log.Warn("bridge_ldap_rootdse_failed", "ldap_result_code", ldapResultCode(err))
		return Entry{}, fmt.Errorf("%w: rootDSE", ErrUnavailable)
	}
	e := Entry{}
	for _, a := range res.Entries[0].Attributes {
		e.Attributes = append(e.Attributes, Attribute{Name: a.Name, Values: a.ByteValues})
	}
	return e, nil
}

func (s *session) SearchAll(ctx context.Context, req SearchRequest, limit int) ([]Entry, bool, error) {
	if limit < 1 {
		return nil, false, errors.New("ldapconn: limit must be positive")
	}
	if req.PageSize == 0 {
		req.PageSize = uint32(min(limit+1, DefaultSearchAllPage))
	}
	req.MaxEntries = int(req.PageSize)
	var out []Entry
	var cookie []byte
	for {
		res, next, err := s.c.page(ctx, s.conn, req, cookie)
		if err != nil {
			return nil, false, err
		}
		out = append(out, res.Entries...)
		if len(out) > limit {
			return out[:limit], true, nil
		}
		if len(next) == 0 {
			return out, false, nil
		}
		if len(out) == limit {
			return out, true, nil
		}
		cookie = next
	}
}

// DefaultSearchAllPage is SearchAll's page size when the request has none.
const DefaultSearchAllPage = 500

// BindUser implements CredentialDirectory.
func (c *Client) BindUser(ctx context.Context, dn string, password []byte) error {
	if dn == "" || len(password) == 0 {
		return ErrEmptyCredentials
	}
	ctx, cancel := context.WithTimeout(ctx, c.connectBudget())
	defer cancel()
	conn, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// go-ldap's simple bind takes the password as a string, so one
	// immutable copy exists for the duration of this call and cannot be
	// overwritten; it becomes unreachable when the bind returns. The
	// password policy request control is non-critical: servers without it
	// (Active Directory) ignore it.
	res, err := conn.SimpleBind(&ldap.SimpleBindRequest{
		Username: dn, Password: string(password),
		Controls: []ldap.Control{ldap.NewControlBeheraPasswordPolicy()},
	})
	pp := ""
	if res != nil {
		if c, ok := ldap.FindControl(res.Controls, ldap.ControlTypeBeheraPasswordPolicy).(*ldap.ControlBeheraPasswordPolicy); ok {
			pp = ppolicyName(c.Error)
		}
	}
	if err == nil {
		if pp == PPolicyChangeAfterReset {
			return &BindError{Code: 0, PasswordPolicy: pp}
		}
		return nil
	}
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode < ldap.ErrorNetwork {
		diag := ""
		if le.Err != nil {
			diag = le.Err.Error()
		}
		return &BindError{Code: le.ResultCode, Diagnostic: diag, PasswordPolicy: pp}
	}
	return fmt.Errorf("%w: user bind", ErrUnavailable)
}
