// Package ldaptest is an in-process LDAPS directory for tests and local
// trials of the directory bridge. It speaks just enough LDAP (simple bind,
// search with the RFC 2696 paged-results control, the rootDSE) over TLS
// with a throwaway CA, evaluates the filter forms the bridge sends
// (and/or/not, equality, presence, LDAP_MATCHING_RULE_IN_CHAIN), and models
// Active Directory's bind diagnostics ("data 52e", "data 775", ...).
//
// It records every operation per connection, so tests can assert which
// connection did what and what never reached the server. It is test
// infrastructure: nothing in the agent imports it.
package ldaptest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// ADCapabilityOID is LDAP_CAP_ACTIVE_DIRECTORY_OID, advertised in the
// rootDSE's supportedCapabilities by Active Directory.
const ADCapabilityOID = "1.2.840.113556.1.4.800"

// Entry is one directory object.
type Entry struct {
	DN    string
	Attrs map[string][][]byte
	// Password, when set, makes the entry bindable.
	Password string
	// BindCode and BindDiag, when BindCode is not 0, are returned to a bind
	// with the right password instead of success (AD account states).
	BindCode uint16
	BindDiag string
	// BindAnyPassword returns BindCode and BindDiag whatever the password,
	// as Active Directory does for a locked account (data 775).
	BindAnyPassword bool
	// PPolicy makes a non-AD server answer binds with a draft-behera password
	// policy response control the way OpenLDAP's ppolicy overlay does:
	// "account_locked" (regardless of the password), "password_expired"
	// (bind fails, only with the right password) or "change_after_reset"
	// (bind succeeds, only with the right password).
	PPolicy string
}

// Op is one recorded operation.
type Op struct {
	Conn int
	Kind string // "bind", "search"
	// BindDN is the bind's DN, or the DN the connection was bound as when
	// it searched ("" for anonymous).
	BindDN        string
	EmptyPassword bool
	Base          string
	Filter        string
	Result        uint16
}

// Server is the fake directory.
type Server struct {
	// AD makes the server advertise Active Directory and use AD bind
	// diagnostics.
	AD bool
	// BindDelay is added to every bind (timing tests).
	BindDelay time.Duration
	// MaxValRange is the most values of one attribute returned per read
	// (DefaultMaxValRange when 0).
	MaxValRange int
	// NamingContexts are published in the rootDSE (namingContexts), the
	// first also as defaultNamingContext. Like Active Directory, a search
	// does not descend from one naming context into another below it.
	NamingContexts []string
	// Hidden lists DNs the service account cannot read: searches never
	// return them.
	Hidden []string
	// SendAllAttributes makes the server ignore the requested attribute
	// list and send every attribute of an entry (a misbehaving directory),
	// so tests can check what the bridge lets out.
	SendAllAttributes bool

	ln     net.Listener
	tlsCfg *tls.Config
	CAPool *x509.CertPool
	CAPEM  []byte

	mu      sync.Mutex
	entries []*Entry
	ops     []Op
	conns   int
	open    int
}

// New returns a server with a fresh throwaway CA and a certificate for
// 127.0.0.1 and "ldap.test". Call Start to listen.
func New() (*Server, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ldaptest throwaway CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ldap.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"ldap.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &Server{
		tlsCfg: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}, MinVersion: tls.VersionTLS12},
		CAPool: pool,
		CAPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
	}, nil
}

// Add adds entries.
func (s *Server) Add(entries ...*Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, entries...)
}

// Start listens on addr ("127.0.0.1:0" for any port) and serves LDAPS.
func (s *Server) Start(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.open++
			id := s.conns
			s.mu.Unlock()
			go func() {
				defer func() {
					s.mu.Lock()
					s.open--
					s.mu.Unlock()
				}()
				s.serve(c, id)
			}()
		}
	}()
	return nil
}

func (s *Server) maxValRange() int {
	if s.MaxValRange > 0 {
		return s.MaxValRange
	}
	return DefaultMaxValRange
}

// Addr is the listening address.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Close stops listening.
func (s *Server) Close() error { return s.ln.Close() }

// Ops returns the recorded operations.
func (s *Server) Ops() []Op {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Op(nil), s.ops...)
}

// ResetOps clears the recorded operations.
func (s *Server) ResetOps() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = nil
}

// OpenConns is the number of connections being served.
func (s *Server) OpenConns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open
}

func (s *Server) record(op Op) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = append(s.ops, op)
}

func (s *Server) find(dn string) *Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if strings.EqualFold(e.DN, dn) {
			return e
		}
	}
	return nil
}

func (s *Server) serve(c net.Conn, id int) {
	defer c.Close()
	conn := tls.Server(c, s.tlsCfg)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := conn.Handshake(); err != nil {
		return
	}
	boundAs := ""
	issued := map[string]int{}
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil || len(p.Children) < 2 {
			return
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		msgID, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			code, diag, dn, pp := s.bind(op)
			reqDN := ""
			if len(op.Children) > 1 {
				reqDN = ber.DecodeString(op.Children[1].Data.Bytes())
			}
			s.record(Op{Conn: id, Kind: "bind", BindDN: reqDN, EmptyPassword: len(op.Children) > 2 && len(op.Children[2].Data.Bytes()) == 0, Result: code})
			if code == 0 {
				boundAs = dn
			} else {
				boundAs = ""
			}
			resp := result(msgID, ldap.ApplicationBindResponse, code, diag)
			if pp >= 0 {
				resp.AppendChild(ppolicyControl(pp))
			}
			_, _ = conn.Write(resp.Bytes())
		case ldap.ApplicationSearchRequest:
			s.search(conn, msgID, p, op, id, boundAs, issued)
		case ldap.ApplicationUnbindRequest:
			return
		default:
			_, _ = conn.Write(result(msgID, ldap.ApplicationExtendedResponse, ldap.LDAPResultProtocolError, "").Bytes())
		}
	}
}

func (s *Server) adDiag(sub string) string {
	if !s.AD {
		return ""
	}
	return "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data " + sub + ", v4563"
}

func (s *Server) bind(op *ber.Packet) (uint16, string, string, int) {
	code, diag, dn := s.bindResult(op)
	if s.AD {
		return code, diag, dn, -1
	}
	e := s.find(dn)
	if e == nil || e.PPolicy == "" {
		return code, diag, dn, -1
	}
	pw := ""
	if len(op.Children) > 2 {
		pw = string(op.Children[2].Data.Bytes())
	}
	switch {
	case e.PPolicy == "account_locked":
		return ldap.LDAPResultInvalidCredentials, "", dn, 1
	case pw != e.Password:
		return code, diag, dn, -1
	case e.PPolicy == "password_expired":
		return ldap.LDAPResultInvalidCredentials, "", dn, 0
	case e.PPolicy == "change_after_reset":
		return 0, "", dn, 2
	}
	return code, diag, dn, -1
}

func (s *Server) bindResult(op *ber.Packet) (uint16, string, string) {
	if s.BindDelay > 0 {
		time.Sleep(s.BindDelay)
	}
	if len(op.Children) < 3 {
		return ldap.LDAPResultProtocolError, "", ""
	}
	dn := ber.DecodeString(op.Children[1].Data.Bytes())
	pw := string(op.Children[2].Data.Bytes())
	if pw == "" {
		// RFC 4513 unauthenticated bind: many servers accept it. The bridge
		// must never send one; record it and accept, as a real server would.
		return 0, "", ""
	}
	e := s.find(dn)
	if e == nil || e.Password == "" {
		return ldap.LDAPResultInvalidCredentials, s.adDiag("52e"), dn
	}
	if e.BindAnyPassword && e.BindCode != 0 {
		return e.BindCode, e.BindDiag, dn
	}
	if e.Password != pw {
		return ldap.LDAPResultInvalidCredentials, s.adDiag("52e"), dn
	}
	if e.BindCode != 0 {
		return e.BindCode, e.BindDiag, dn
	}
	return 0, "", dn
}

// ADBindDiag returns AD's diagnostic message for a sub-code such as "775".
func ADBindDiag(sub string) string {
	return "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data " + sub + ", v4563"
}

func (s *Server) search(conn net.Conn, msgID int64, p, op *ber.Packet, connID int, boundAs string, issued map[string]int) {
	if len(op.Children) < 8 {
		_, _ = conn.Write(result(msgID, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError, "").Bytes())
		return
	}
	base := ber.DecodeString(op.Children[0].Data.Bytes())
	scope, _ := op.Children[1].Value.(int64)
	filter := op.Children[6]
	fstr, _ := ldap.DecompileFilter(filter)
	var attrs []string
	for _, a := range op.Children[7].Children {
		attrs = append(attrs, ber.DecodeString(a.Data.Bytes()))
	}
	if s.SendAllAttributes {
		attrs = nil
	}
	pageSize, cookie := pagingOf(p)
	s.record(Op{Conn: connID, Kind: "search", BindDN: boundAs, Base: base, Filter: fstr})

	if boundAs == "" && base != "" {
		_, _ = conn.Write(result(msgID, ldap.ApplicationSearchResultDone, ldap.LDAPResultInsufficientAccessRights, "").Bytes())
		return
	}
	var matches []*Entry
	if base == "" && scope == 0 {
		matches = []*Entry{s.rootDSE()}
	} else {
		s.mu.Lock()
		all := append([]*Entry(nil), s.entries...)
		s.mu.Unlock()
		for _, e := range all {
			if s.inScope(e.DN, base, int(scope)) && !s.hidden(e.DN) && s.match(filter, e, all) {
				matches = append(matches, e)
			}
		}
	}
	start := 0
	if len(cookie) > 0 {
		i, ok := issued[string(cookie)]
		if !ok {
			_, _ = conn.Write(result(msgID, ldap.ApplicationSearchResultDone, ldap.LDAPResultUnwillingToPerform, "").Bytes())
			return
		}
		delete(issued, string(cookie))
		start = i
	}
	end := len(matches)
	if pageSize > 0 && start+pageSize < end {
		end = start + pageSize
	}
	for _, e := range matches[start:end] {
		msg := envelope(msgID)
		msg.AppendChild(encodeEntry(e, attrs, s.maxValRange()))
		_, _ = conn.Write(msg.Bytes())
	}
	done := result(msgID, ldap.ApplicationSearchResultDone, 0, "")
	if pageSize > 0 {
		var next []byte
		if end < len(matches) {
			next = fmt.Appendf(nil, "c%d-%d", connID, end)
			issued[string(next)] = end
		}
		ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
		ctrls.AppendChild((&ldap.ControlPaging{Cookie: next}).Encode())
		done.AppendChild(ctrls)
	}
	_, _ = conn.Write(done.Bytes())
}

func (s *Server) rootDSE() *Entry {
	caps := [][]byte{[]byte("1.2.840.113556.1.4.1791")}
	if s.AD {
		caps = append(caps, []byte(ADCapabilityOID))
	}
	e := &Entry{DN: "", Attrs: map[string][][]byte{
		"supportedLDAPVersion":  {[]byte("3")},
		"supportedCapabilities": caps,
	}}
	if len(s.NamingContexts) > 0 {
		e.Attrs["namingContexts"] = b(s.NamingContexts...)
		e.Attrs["defaultNamingContext"] = b(s.NamingContexts[0])
	}
	return e
}

func (s *Server) hidden(dn string) bool {
	for _, h := range s.Hidden {
		if strings.EqualFold(h, dn) {
			return true
		}
	}
	return false
}

// nearestNC is the longest naming context that is dn or contains it ("" when
// none).
func (s *Server) nearestNC(dn *ldap.DN) string {
	best, depth := "", -1
	for _, nc := range s.NamingContexts {
		n := parseDN(nc)
		if (n.EqualFold(dn) || n.AncestorOfFold(dn)) && len(n.RDNs) > depth {
			best, depth = strings.ToLower(nc), len(n.RDNs)
		}
	}
	return best
}

// inScope reports whether dn is within base at scope and, like Active
// Directory, in the same naming context as base.
func (s *Server) inScope(dn, base string, scope int) bool {
	if !inScope(dn, base, scope) {
		return false
	}
	return len(s.NamingContexts) == 0 || s.nearestNC(parseDN(dn)) == s.nearestNC(parseDN(base))
}

func pagingOf(p *ber.Packet) (int, []byte) {
	if len(p.Children) < 3 {
		return 0, nil
	}
	var ctrls []ldap.Control
	for _, c := range p.Children[2].Children {
		if dc, err := ldap.DecodeControl(c); err == nil {
			ctrls = append(ctrls, dc)
		}
	}
	if pc, ok := ldap.FindControl(ctrls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok {
		return int(pc.PagingSize), pc.Cookie
	}
	return 0, nil
}

func parseDN(s string) *ldap.DN {
	d, err := ldap.ParseDN(s)
	if err != nil {
		return &ldap.DN{}
	}
	return d
}

func inScope(dn, base string, scope int) bool {
	d, b := parseDN(dn), parseDN(base)
	switch scope {
	case 0:
		return b.EqualFold(d)
	case 1:
		return len(d.RDNs) == len(b.RDNs)+1 && b.AncestorOfFold(d)
	default:
		return b.EqualFold(d) || b.AncestorOfFold(d)
	}
}

func (e *Entry) values(name string) [][]byte {
	if strings.EqualFold(name, "distinguishedName") {
		return [][]byte{[]byte(e.DN)}
	}
	for k, v := range e.Attrs {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func (s *Server) match(f *ber.Packet, e *Entry, all []*Entry) bool {
	switch f.Tag {
	case ldap.FilterAnd:
		for _, c := range f.Children {
			if !s.match(c, e, all) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range f.Children {
			if s.match(c, e, all) {
				return true
			}
		}
		return false
	case ldap.FilterNot:
		return len(f.Children) == 1 && !s.match(f.Children[0], e, all)
	case ldap.FilterEqualityMatch:
		name := ber.DecodeString(f.Children[0].Data.Bytes())
		want := f.Children[1].Data.Bytes()
		for _, v := range e.values(name) {
			if valueEqual(v, want) {
				return true
			}
		}
		return false
	case ldap.FilterPresent:
		return len(e.values(ber.DecodeString(f.Data.Bytes()))) > 0
	case ldap.FilterExtensibleMatch:
		var rule, typ, val string
		for _, c := range f.Children {
			switch c.Tag {
			case ldap.MatchingRuleAssertionMatchingRule:
				rule = ber.DecodeString(c.Data.Bytes())
			case ldap.MatchingRuleAssertionType:
				typ = ber.DecodeString(c.Data.Bytes())
			case ldap.MatchingRuleAssertionMatchValue:
				val = ber.DecodeString(c.Data.Bytes())
			}
		}
		if rule != "1.2.840.113556.1.4.1941" || !strings.EqualFold(typ, "member") {
			return false
		}
		return transitiveMember(e, val, all, map[string]bool{})
	default:
		return false
	}
}

// transitiveMember reports whether dn is a member of group g, directly or
// through nested groups.
func transitiveMember(g *Entry, dn string, all []*Entry, seen map[string]bool) bool {
	key := strings.ToLower(g.DN)
	if seen[key] {
		return false
	}
	seen[key] = true
	for _, m := range g.values("member") {
		if strings.EqualFold(string(m), dn) {
			return true
		}
		for _, sub := range all {
			if strings.EqualFold(sub.DN, string(m)) && transitiveMember(sub, dn, all, seen) {
				return true
			}
		}
	}
	return false
}

func envelope(id int64) *ber.Packet {
	msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	return msg
}

func result(id int64, tag ber.Tag, code uint16, diag string) *ber.Packet {
	msg := envelope(id)
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Result")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diagnosticMessage"))
	msg.AppendChild(op)
	return msg
}

// DefaultMaxValRange is Active Directory's default MaxValRange: the most
// values of one attribute returned in one read.
const DefaultMaxValRange = 1500

// rangeRequest parses "<attr>;range=<low>-<high|*>".
func rangeRequest(a string) (base string, low, high int, ok bool) {
	b, opt, found := strings.Cut(a, ";")
	if !found {
		return a, 0, -1, true
	}
	r, ok := strings.CutPrefix(strings.ToLower(opt), "range=")
	if !ok {
		return "", 0, 0, false
	}
	ls, hs, ok := strings.Cut(r, "-")
	if !ok {
		return "", 0, 0, false
	}
	low, err := strconv.Atoi(ls)
	if err != nil {
		return "", 0, 0, false
	}
	high = -1
	if hs != "*" {
		if high, err = strconv.Atoi(hs); err != nil {
			return "", 0, 0, false
		}
	}
	return b, low, high, true
}

// encodeEntry returns the requested attributes. Like Active Directory, a
// multi-valued attribute with more than maxRange values is returned in
// ranges: "member;range=0-1499" for a plain request, and the next range for
// "member;range=1500-*"; the last range ends in "-*".
func encodeEntry(e *Entry, attrs []string, maxRange int) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "Entry")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "DN"))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attributes")
	// want reports whether name is requested and the requested range.
	want := func(name string) (bool, int, int, bool) {
		if len(attrs) == 0 {
			return true, 0, -1, false
		}
		for _, a := range attrs {
			if a == "1.1" {
				return false, 0, 0, false
			}
			if a == "*" {
				return true, 0, -1, false
			}
			base, low, high, ok := rangeRequest(a)
			if ok && strings.EqualFold(base, name) {
				return true, low, high, strings.Contains(a, ";")
			}
		}
		return false, 0, 0, false
	}
	names := make([]string, 0, len(e.Attrs)+1)
	for k := range e.Attrs {
		names = append(names, k)
	}
	names = append(names, "distinguishedName")
	for _, name := range names {
		vals := e.values(name)
		ok, low, high, ranged := want(name)
		if !ok || len(vals) == 0 {
			continue
		}
		if name == "distinguishedName" && e.DN == "" {
			continue
		}
		outName := name
		if ranged || len(vals) > maxRange {
			if low >= len(vals) {
				continue
			}
			end := min(len(vals), low+maxRange)
			if high >= 0 {
				end = min(end, high+1)
			}
			if end == len(vals) {
				outName = fmt.Sprintf("%s;range=%d-*", name, low)
			} else {
				outName = fmt.Sprintf("%s;range=%d-%d", name, low, end-1)
			}
			vals = vals[low:end]
		}
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, outName, "Type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Values")
		for _, v := range vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(v), "Value"))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	p.AppendChild(list)
	return p
}

// ppolicyControl is the controls element of a response carrying a
// draft-behera PasswordPolicyResponseValue with only the error field.
func ppolicyControl(errCode int) *ber.Packet {
	value := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PasswordPolicyResponseValue")
	value.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 1, string([]byte{byte(errCode)}), "error"))
	ctrl := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Control")
	ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, ldap.ControlTypeBeheraPasswordPolicy, "OID"))
	ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(value.Bytes()), "Value"))
	ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
	ctrls.AppendChild(ctrl)
	return ctrls
}

// valueEqual compares an attribute value with an equality assertion: case
// insensitively for text, byte for byte when either is not UTF-8 (binary
// values such as objectGUID, whose bytes strings.EqualFold would all read
// as U+FFFD and so match each other).
func valueEqual(v, want []byte) bool {
	if !utf8.Valid(v) || !utf8.Valid(want) {
		return bytes.Equal(v, want)
	}
	return strings.EqualFold(string(v), string(want))
}
