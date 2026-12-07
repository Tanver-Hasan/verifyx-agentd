package bridge

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

// Query is a directory search made by a local diagnostic tool (the console
// and the directory CLI) instead of the tenant Worker. It goes through the
// same validation as POST /v1/search (validateSearch) and the same directory
// client and service account. It reads one page and never opens a cursor.
type Query struct {
	// Scope is "base", "one" or "sub".
	Scope  string
	Filter string
	// Attributes defaults to the whole allow-list.
	Attributes []string
	// PageSize defaults to, and is capped by, the config's max_page_size.
	PageSize int
}

// QueryResult is one page of results in the bridge's output form.
type QueryResult struct {
	Entries []QueryEntry
	// More is true when the directory had more entries than this page.
	More bool
}

// QueryEntry is one entry with allow-listed attributes, sorted by name.
type QueryEntry struct {
	DN         string
	Attributes []QueryAttribute
}

// QueryAttribute is one attribute as the bridge returns it.
type QueryAttribute struct {
	Name     string
	Values   []string
	Encoding string // "base64" for binary values
	UUID     string // objectGUID as a UUID
}

// Query runs q against the directory. Results are returned to the caller
// only: nothing about them, nor the filter, is logged.
func (s *Server) Query(ctx context.Context, q Query) (*QueryResult, error) {
	req, requested, err := s.validateSearch(searchRequestBody{
		Scope: q.Scope, Filter: q.Filter, Attributes: q.Attributes, PageSize: q.PageSize,
	})
	if err != nil {
		return nil, err
	}
	if err := s.checkNamingContext(ctx, req.BaseDN); err != nil {
		return nil, err
	}
	req.SinglePage = true
	res, err := s.dir.Search(ctx, req)
	if err != nil {
		return nil, err
	}
	out := &QueryResult{More: res.More || res.Cursor != "", Entries: make([]QueryEntry, 0, len(res.Entries))}
	for _, e := range res.Entries {
		f := s.formatEntry(e, requested)
		entry := QueryEntry{DN: f.DN}
		for name, v := range f.Attributes {
			entry.Attributes = append(entry.Attributes, QueryAttribute{Name: name, Values: v.Values, Encoding: v.Encoding, UUID: v.UUID})
		}
		sort.Slice(entry.Attributes, func(i, j int) bool {
			return strings.ToLower(entry.Attributes[i].Name) < strings.ToLower(entry.Attributes[j].Name)
		})
		out.Entries = append(out.Entries, entry)
	}
	return out, nil
}

// QueryFailure maps a Query error to a stable code: a validation reason
// such as "filter_attribute_not_allowed", or a directory error kind such as
// "unavailable" or "bind_failed".
func QueryFailure(err error) string {
	var br *badRequest
	if errors.As(err, &br) {
		return br.reason
	}
	return errorKind(err)
}

// IsRejected reports whether err is a validation rejection (the request was
// never sent to the directory).
func IsRejected(err error) bool {
	var br *badRequest
	return errors.As(err, &br)
}

// loginAttributeCandidates are the attributes a user commonly signs in
// with. LoginAttributes offers those that are on the allow-list.
var loginAttributeCandidates = []string{"sAMAccountName", "userPrincipalName", "mail", "uid", "cn"}

// maxLookupValueBytes bounds a looked-up login value.
const maxLookupValueBytes = 256

// LoginAttributes returns the allow-listed attributes a user can be looked
// up by, in their configured spelling.
func (s *Server) LoginAttributes() []string {
	var out []string
	for _, a := range loginAttributeCandidates {
		if canonical, ok := s.allow[strings.ToLower(a)]; ok {
			out = append(out, canonical)
		}
	}
	return out
}

// LookupFilter builds an equality filter for one login value. The value is
// escaped per RFC 4515 (ldap.EscapeFilter: '*', '(', ')', '\', NUL and
// non-ASCII bytes become \XX), never concatenated raw. The attribute must
// be one of LoginAttributes.
func (s *Server) LookupFilter(attribute, value string) (string, error) {
	return s.lookupFilter(attribute, value, maxLookupValueBytes)
}

// lookupFilter is LookupFilter with a byte bound: credential verification
// allows 256 characters, which can be up to 1024 bytes of UTF-8.
func (s *Server) lookupFilter(attribute, value string, maxBytes int) (string, error) {
	canonical, ok := s.allow[strings.ToLower(attribute)]
	if !ok || !isLoginAttribute(canonical) {
		return "", reject("lookup_attribute_not_allowed")
	}
	if value == "" || len(value) > maxBytes || !utf8.ValidString(value) {
		return "", reject("bad_lookup_value")
	}
	return "(" + canonical + "=" + ldap.EscapeFilter(value) + ")", nil
}

func isLoginAttribute(name string) bool {
	for _, a := range loginAttributeCandidates {
		if strings.EqualFold(a, name) {
			return true
		}
	}
	return false
}

// Lookup finds the entry whose login attribute equals value and returns it
// with every allow-listed attribute. It asks for two entries so that an
// ambiguous value is visible (More, or two entries).
func (s *Server) Lookup(ctx context.Context, attribute, value string) (*QueryResult, error) {
	filter, err := s.LookupFilter(attribute, value)
	if err != nil {
		return nil, err
	}
	return s.Query(ctx, Query{Scope: "sub", Filter: filter, PageSize: min(2, s.cfg.MaxPageSize)})
}

// ProbeTLS connects to the directory once without binding and reports the
// TLS session and certificate (see ldapconn.ProbeTLS).
func (s *Server) ProbeTLS(ctx context.Context) (*ldapconn.TLSInfo, error) {
	return ldapconn.ProbeTLS(ctx, s.cfg.DirectoryConfig(slog.New(slog.DiscardHandler)))
}

// EffectiveConfig is the bridge configuration as it is in force, for local
// display (the console and "config show"). Secret-bearing fields are
// reduced to "set" or "not set", and the bind password to where it comes
// from; the password itself is never included.
type EffectiveConfig struct {
	Listen      string
	Issuer      string
	ConnectorID string
	MaxPageSize int
	Timeouts    struct{ Dial, TLSHandshake, Operation string }
	LDAP        struct {
		URL                string
		StartTLS           bool
		TLSMode            string
		ServerName         string
		CAFile             string
		BindDN             string // "set" or "not set"
		BindPasswordSource string // "file" or "environment variable <NAME>"
		BaseDN             string
		AllowedAttributes  []string
		// DroppedSecretAttributes are never-returned names that
		// ldap.allowed_attributes listed and the bridge dropped; they are
		// not in AllowedAttributes.
		DroppedSecretAttributes []string
	}
}

// Effective returns the configuration in force.
func (c *Config) Effective() EffectiveConfig {
	var e EffectiveConfig
	e.Listen = c.Listen
	e.Issuer = c.Issuer
	e.ConnectorID = c.ConnectorID
	e.MaxPageSize = c.MaxPageSize
	e.Timeouts.Dial = time.Duration(c.Timeouts.Dial).String()
	e.Timeouts.TLSHandshake = time.Duration(c.Timeouts.TLSHandshake).String()
	e.Timeouts.Operation = time.Duration(c.Timeouts.Operation).String()
	e.LDAP.URL = c.LDAP.URL
	e.LDAP.StartTLS = c.LDAP.StartTLS
	e.LDAP.TLSMode = c.LDAP.TLSMode()
	e.LDAP.ServerName = c.LDAP.EffectiveServerName()
	e.LDAP.CAFile = c.LDAP.CAFile
	e.LDAP.BindDN = "not set"
	if strings.TrimSpace(c.LDAP.BindDN) != "" {
		e.LDAP.BindDN = "set"
	}
	switch {
	case c.LDAP.BindPasswordEnv != "":
		e.LDAP.BindPasswordSource = "environment variable " + c.LDAP.BindPasswordEnv
	case c.LDAP.BindPasswordFile != "":
		e.LDAP.BindPasswordSource = "file"
	default:
		e.LDAP.BindPasswordSource = "not set"
	}
	e.LDAP.BaseDN = c.LDAP.BaseDN
	e.LDAP.AllowedAttributes = append([]string(nil), c.LDAP.AllowedAttributes...)
	e.LDAP.DroppedSecretAttributes = c.DroppedSecretAttributes()
	return e
}

// Effective returns the server's configuration in force.
func (s *Server) Effective() EffectiveConfig { return s.cfg.Effective() }
