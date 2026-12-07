package ldapconn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

func TestGUIDToUUIDKnownVector(t *testing.T) {
	// Bytes 00..0f as stored by AD. .NET new Guid(byte[]) and the AD
	// "objectGUID" display both read this as 03020100-0504-0706-0809-0a0b0c0d0e0f.
	b := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	got, err := GUIDToUUID(b)
	if err != nil {
		t.Fatal(err)
	}
	if want := "03020100-0504-0706-0809-0a0b0c0d0e0f"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	// Round trip of the documented mixed-endian layout.
	b2 := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	if got, _ := GUIDToUUID(b2); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("got %s", got)
	}
	if _, err := GUIDToUUID(b[:15]); err == nil {
		t.Fatal("short GUID accepted")
	}
}

type pki struct {
	caPool *x509.CertPool
	leaf   tls.Certificate
}

// newPKI returns a CA and a leaf for 127.0.0.1 / ldap.test signed by it.
func newPKI(t *testing.T) pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "ldap.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"ldap.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pki{caPool: pool, leaf: tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}
}

// fakeLDAP is a minimal LDAP responder for bind and search.
type fakeLDAP struct {
	t        *testing.T
	ln       net.Listener
	tlsCfg   *tls.Config
	startTLS bool // plain listener that expects StartTLS first

	// startTLSResult is returned to StartTLS; afterStartTLS is written in
	// clear instead of a TLS handshake when non-nil.
	startTLSResult int64
	afterStartTLS  []byte

	bindResult int64
	entries    []*ber.Packet
	cookie     []byte

	// pages, when set, serves a multi-page search the way Active Directory
	// does: each page's cookie is valid only on the connection that issued
	// it, and a cookie from another connection is refused.
	pages [][]*ber.Packet

	mu       sync.Mutex
	accepts  int
	open     int      // connections currently being served
	received []uint64 // application tags of requests
	paging   [][]byte // cookies received
	searches []searchRec
}

type searchRec struct {
	conn   int
	cookie string
}

func (f *fakeLDAP) openConns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}

func (f *fakeLDAP) searchLog() []searchRec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]searchRec(nil), f.searches...)
}

func (f *fakeLDAP) acceptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepts
}

// waitFor polls cond for up to 3 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fakeLDAP) addr() string { return f.ln.Addr().String() }

func startFake(t *testing.T, f *fakeLDAP) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.t = t
	f.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.accepts++
			f.open++
			connID := f.accepts
			f.mu.Unlock()
			go func() {
				defer func() {
					f.mu.Lock()
					f.open--
					f.mu.Unlock()
				}()
				f.serve(c, connID)
			}()
		}
	}()
}

func (f *fakeLDAP) record(tag uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.received = append(f.received, tag)
}

func (f *fakeLDAP) serve(c net.Conn, connID int) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	issued := map[string]int{} // cookies this connection issued -> page index
	var conn net.Conn = c
	if !f.startTLS {
		tc := tls.Server(c, f.tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		conn = tc
	}
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		f.record(uint64(op.Tag))
		switch op.Tag {
		case ldap.ApplicationExtendedRequest:
			_, _ = conn.Write(result(id, ldap.ApplicationExtendedResponse, f.startTLSResult).Bytes())
			if f.startTLSResult != 0 {
				continue
			}
			if f.afterStartTLS != nil {
				_, _ = conn.Write(f.afterStartTLS)
				return
			}
			tc := tls.Server(conn, f.tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
		case ldap.ApplicationBindRequest:
			_, _ = conn.Write(result(id, ldap.ApplicationBindResponse, f.bindResult).Bytes())
		case ldap.ApplicationSearchRequest:
			cookie := f.recordPaging(p, connID)
			if f.pages != nil {
				idx := 0
				if len(cookie) > 0 {
					i, ok := issued[string(cookie)]
					if !ok {
						// AD: a paging cookie from another connection is invalid.
						_, _ = conn.Write(result(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultUnwillingToPerform).Bytes())
						continue
					}
					delete(issued, string(cookie))
					idx = i
				}
				for _, e := range f.pages[idx] {
					msg := envelope(id)
					msg.AppendChild(e)
					_, _ = conn.Write(msg.Bytes())
				}
				var next []byte
				if idx+1 < len(f.pages) {
					next = fmt.Appendf(nil, "conn%d-page%d", connID, idx+1)
					issued[string(next)] = idx + 1
				}
				done := result(id, ldap.ApplicationSearchResultDone, 0)
				ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
				ctrls.AppendChild((&ldap.ControlPaging{Cookie: next}).Encode())
				done.AppendChild(ctrls)
				_, _ = conn.Write(done.Bytes())
				continue
			}
			for _, e := range f.entries {
				msg := envelope(id)
				msg.AppendChild(e)
				_, _ = conn.Write(msg.Bytes())
			}
			done := result(id, ldap.ApplicationSearchResultDone, 0)
			ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
			ctrls.AppendChild((&ldap.ControlPaging{Cookie: f.cookie}).Encode())
			done.AppendChild(ctrls)
			_, _ = conn.Write(done.Bytes())
		case ldap.ApplicationUnbindRequest:
			return
		}
	}
}

func (f *fakeLDAP) recordPaging(p *ber.Packet, connID int) []byte {
	if len(p.Children) < 3 {
		return nil
	}
	ctrls := make([]ldap.Control, 0)
	for _, c := range p.Children[2].Children {
		if dc, err := ldap.DecodeControl(c); err == nil {
			ctrls = append(ctrls, dc)
		}
	}
	pc, ok := ldap.FindControl(ctrls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok {
		return nil
	}
	f.mu.Lock()
	f.paging = append(f.paging, pc.Cookie)
	f.searches = append(f.searches, searchRec{conn: connID, cookie: string(pc.Cookie)})
	f.mu.Unlock()
	return pc.Cookie
}

func envelope(id int64) *ber.Packet {
	msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	return msg
}

func result(id int64, tag ber.Tag, code int64) *ber.Packet {
	msg := envelope(id)
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Result")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	msg.AppendChild(op)
	return msg
}

func entry(dn string, attrs map[string][][]byte) *ber.Packet {
	e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "Entry")
	e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "DN"))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attributes")
	for name, vals := range attrs {
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "Type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Values")
		for _, v := range vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(v), "Value"))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	e.AppendChild(list)
	return e
}

func client(t *testing.T, addr, mode string, roots *x509.CertPool) *Client {
	t.Helper()
	return clientWith(t, Config{Address: addr, Mode: mode, RootCAs: roots})
}

// clientWith fills test defaults into cfg and closes the client at cleanup.
func clientWith(t *testing.T, cfg Config) *Client {
	t.Helper()
	cfg.ServerName = "127.0.0.1"
	cfg.BindDN = "CN=svc,DC=example,DC=com"
	cfg.BindPassword = "s3cret"
	cfg.DialTimeout = 2 * time.Second
	cfg.TLSTimeout = 2 * time.Second
	cfg.OperationTimeout = 2 * time.Second
	cfg.ConnectAttempts = 2
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestLDAPSRejectsCertificateFromOtherCA(t *testing.T) {
	server := newPKI(t)
	other := newPKI(t)
	f := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}}
	startFake(t, f)

	err := client(t, f.addr(), ModeLDAPS, other.caPool).Ping(context.Background())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable, got %v", err)
	}
	var certErr *tls.CertificateVerificationError
	if !errors.As(err, &certErr) {
		t.Fatalf("expected certificate verification error, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.received) != 0 {
		t.Fatalf("server received LDAP messages over an untrusted channel: %v", f.received)
	}
	if f.accepts != 1 {
		t.Fatalf("certificate failure was retried: %d connections", f.accepts)
	}
}

func TestLDAPSWrongHostnameFails(t *testing.T) {
	server := newPKI(t)
	f := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}}
	startFake(t, f)
	c := client(t, f.addr(), ModeLDAPS, server.caPool)
	c.cfg.ServerName = "dc.other.test"
	if err := c.Ping(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected failure, got %v", err)
	}
}

func TestStartTLSPlainServerFailsClosed(t *testing.T) {
	server := newPKI(t)
	t.Run("server answers in clear after StartTLS", func(t *testing.T) {
		f := &fakeLDAP{startTLS: true, tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}, afterStartTLS: bytes.Repeat([]byte{0x30}, 64)}
		startFake(t, f)
		err := client(t, f.addr(), ModeStartTLS, server.caPool).Ping(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
		assertOnlyStartTLS(t, f)
	})
	t.Run("server refuses StartTLS", func(t *testing.T) {
		f := &fakeLDAP{startTLS: true, tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}, startTLSResult: ldap.LDAPResultProtocolError}
		startFake(t, f)
		err := client(t, f.addr(), ModeStartTLS, server.caPool).Ping(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
		assertOnlyStartTLS(t, f)
	})
	t.Run("StartTLS with untrusted certificate", func(t *testing.T) {
		other := newPKI(t)
		f := &fakeLDAP{startTLS: true, tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}}
		startFake(t, f)
		err := client(t, f.addr(), ModeStartTLS, other.caPool).Ping(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable, got %v", err)
		}
		assertOnlyStartTLS(t, f)
	})
}

func assertOnlyStartTLS(t *testing.T, f *fakeLDAP) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, tag := range f.received {
		if tag != ldap.ApplicationExtendedRequest {
			t.Fatalf("server received LDAP operation %d before TLS was established", tag)
		}
	}
}

func TestStartTLSThenBindAndSearch(t *testing.T) {
	server := newPKI(t)
	guid := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	f := &fakeLDAP{
		startTLS: true,
		tlsCfg:   &tls.Config{Certificates: []tls.Certificate{server.leaf}},
		entries: []*ber.Packet{
			entry("CN=Ada,OU=People,DC=example,DC=com", map[string][][]byte{"mail": {[]byte("ada@example.com")}, "objectGUID": {guid}}),
		},
		cookie: []byte("next-page"),
	}
	startFake(t, f)
	c := client(t, f.addr(), ModeStartTLS, server.caPool)
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	res, err := c.Search(context.Background(), SearchRequest{
		BaseDN: "DC=example,DC=com", Scope: ScopeSub, Filter: "(mail=*)",
		Attributes: []string{"mail", "objectGUID"}, PageSize: 10,
		MaxEntries: 10, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	// The server's cookie stays inside the bridge; the caller gets a cursor.
	if len(res.Entries) != 1 || !ValidCursor(res.Cursor) || strings.Contains(res.Cursor, "next-page") {
		t.Fatalf("unexpected result: %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.paging) != 1 || len(f.paging[0]) != 0 {
		t.Fatalf("first page must send an empty paging cookie: %q", f.paging)
	}
	if f.received[0] != ldap.ApplicationExtendedRequest {
		t.Fatalf("first operation was %d, not StartTLS", f.received[0])
	}
}

func TestSearchEnforcesEntryCap(t *testing.T) {
	server := newPKI(t)
	f := &fakeLDAP{
		tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}},
		entries: []*ber.Packet{
			entry("CN=a,DC=example,DC=com", nil),
			entry("CN=b,DC=example,DC=com", nil),
		},
	}
	startFake(t, f)
	_, err := client(t, f.addr(), ModeLDAPS, server.caPool).Search(context.Background(), SearchRequest{
		BaseDN: "DC=example,DC=com", Filter: "(cn=*)", PageSize: 1, MaxEntries: 1,
	})
	if !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("expected ErrResultTooLarge, got %v", err)
	}
}

func TestBindFailureIsNotRetried(t *testing.T) {
	server := newPKI(t)
	f := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}, bindResult: ldap.LDAPResultInvalidCredentials}
	startFake(t, f)
	err := client(t, f.addr(), ModeLDAPS, server.caPool).Ping(context.Background())
	if !errors.Is(err, ErrBindFailed) {
		t.Fatalf("expected ErrBindFailed, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.accepts != 1 {
		t.Fatalf("bind failure retried: %d connections", f.accepts)
	}
}

func TestNewRejectsEmptyPassword(t *testing.T) {
	_, err := New(Config{Address: "a:636", Mode: ModeLDAPS, ServerName: "a", BindDN: "CN=x", DialTimeout: 1, TLSTimeout: 1, OperationTimeout: 1})
	if err == nil {
		t.Fatal("empty bind password accepted")
	}
}

func TestValidCursor(t *testing.T) {
	id := newCursorID()
	if !ValidCursor(id) || len(id) != 22 {
		t.Fatalf("generated cursor %q not valid", id)
	}
	if newCursorID() == id {
		t.Fatal("cursor ids repeat")
	}
	for _, bad := range []string{"", "!!!", "AAAA", "AAAAAAAAAAAAAAAAAAAAAA==", string(bytes.Repeat([]byte("A"), 8000)), "AAAAAAAAAAAAAAAAAAAA+/"} {
		if ValidCursor(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// pagedFixture serves three one-entry pages AD-style.
func pagedFixture(t *testing.T) (*fakeLDAP, *x509.CertPool) {
	t.Helper()
	server := newPKI(t)
	f := &fakeLDAP{
		tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}},
		pages: [][]*ber.Packet{
			{entry("CN=a,DC=example,DC=com", nil)},
			{entry("CN=b,DC=example,DC=com", nil)},
			{entry("CN=c,DC=example,DC=com", nil)},
		},
	}
	startFake(t, f)
	return f, server.caPool
}

func pagedRequest() SearchRequest {
	return SearchRequest{
		BaseDN: "DC=example,DC=com", Scope: ScopeSub, Filter: "(cn=*)",
		Attributes: []string{"cn"}, PageSize: 1, MaxEntries: 1, MaxBytes: 1 << 20,
	}
}

func TestPagedSearchContinuesOnSameConnection(t *testing.T) {
	f, roots := pagedFixture(t)
	c := client(t, f.addr(), ModeLDAPS, roots)
	req := pagedRequest()
	var dns []string
	for page := 1; ; page++ {
		res, err := c.Search(context.Background(), req)
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		for _, e := range res.Entries {
			dns = append(dns, e.DN)
		}
		if res.Cursor == "" {
			break
		}
		if !ValidCursor(res.Cursor) {
			t.Fatalf("page %d: cursor %q is not an opaque bridge cursor", page, res.Cursor)
		}
		if page > 3 {
			t.Fatal("paging did not terminate")
		}
		req.Cursor = res.Cursor
	}
	if strings.Join(dns, ";") != "CN=a,DC=example,DC=com;CN=b,DC=example,DC=com;CN=c,DC=example,DC=com" {
		t.Fatalf("entries = %v", dns)
	}
	log := f.searchLog()
	if len(log) != 3 {
		t.Fatalf("searches = %+v", log)
	}
	for i, s := range log {
		if s.conn != log[0].conn {
			t.Fatalf("page %d was requested on connection %d, page 1 on %d", i+1, s.conn, log[0].conn)
		}
	}
	if log[1].cookie != fmt.Sprintf("conn%d-page1", log[0].conn) || log[2].cookie != fmt.Sprintf("conn%d-page2", log[0].conn) {
		t.Fatalf("cookies = %+v", log)
	}
	if f.acceptCount() != 1 {
		t.Fatalf("connections opened = %d, want 1", f.acceptCount())
	}
	// The connection is closed as soon as the last page is delivered.
	if c.cursors.open() != 0 {
		t.Fatalf("open cursors = %d after the last page", c.cursors.open())
	}
	waitFor(t, "LDAP connection closed after the last page", func() bool { return f.openConns() == 0 })
}

func TestCursorIsBoundToItsQuery(t *testing.T) {
	f, roots := pagedFixture(t)
	c := client(t, f.addr(), ModeLDAPS, roots)
	req := pagedRequest()
	res, err := c.Search(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*SearchRequest){
		"base dn":    func(r *SearchRequest) { r.BaseDN = "OU=x,DC=example,DC=com" },
		"scope":      func(r *SearchRequest) { r.Scope = ScopeOne },
		"filter":     func(r *SearchRequest) { r.Filter = "(mail=*)" },
		"attributes": func(r *SearchRequest) { r.Attributes = []string{"cn", "mail"} },
		"page size":  func(r *SearchRequest) { r.PageSize = 2 },
	} {
		other := pagedRequest()
		mutate(&other)
		other.Cursor = res.Cursor
		if _, err := c.Search(context.Background(), other); !errors.Is(err, ErrCursorMismatch) {
			t.Fatalf("%s: expected ErrCursorMismatch, got %v", name, err)
		}
	}
	// The rightful owner can still continue.
	req.Cursor = res.Cursor
	if _, err := c.Search(context.Background(), req); err != nil {
		t.Fatalf("continuation after mismatches: %v", err)
	}
}

func TestExpiredAndUnknownCursorsFailCleanly(t *testing.T) {
	f, roots := pagedFixture(t)
	c := clientWith(t, Config{Address: f.addr(), Mode: ModeLDAPS, RootCAs: roots, CursorIdleTTL: 50 * time.Millisecond})
	req := pagedRequest()
	res, err := c.Search(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	// The sweeper closes the idle connection without any further request.
	waitFor(t, "idle cursor connection closed", func() bool { return f.openConns() == 0 && c.cursors.open() == 0 })
	req.Cursor = res.Cursor
	if _, err := c.Search(context.Background(), req); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("expired cursor: got %v", err)
	}
	accepts := f.acceptCount()
	req.Cursor = newCursorID()
	if _, err := c.Search(context.Background(), req); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("unknown cursor: got %v", err)
	}
	if f.acceptCount() != accepts {
		t.Fatal("an unknown cursor opened a directory connection")
	}
}

func TestCursorTableFullRefusesNewPagedSearch(t *testing.T) {
	f, roots := pagedFixture(t)
	c := clientWith(t, Config{Address: f.addr(), Mode: ModeLDAPS, RootCAs: roots, MaxCursors: 1})
	first, err := c.Search(context.Background(), pagedRequest())
	if err != nil || first.Cursor == "" {
		t.Fatalf("first: %+v %v", first, err)
	}
	if _, err := c.Search(context.Background(), pagedRequest()); !errors.Is(err, ErrTooManyCursors) {
		t.Fatalf("second: expected ErrTooManyCursors, got %v", err)
	}
	// The refused search's connection is closed; the first cursor survives.
	waitFor(t, "refused connection closed", func() bool { return f.openConns() == 1 })
	req := pagedRequest()
	req.Cursor = first.Cursor
	if _, err := c.Search(context.Background(), req); err != nil {
		t.Fatalf("first cursor evicted: %v", err)
	}
}

func TestConcurrentUseOfOneCursorIsRejected(t *testing.T) {
	f, roots := pagedFixture(t)
	c := client(t, f.addr(), ModeLDAPS, roots)
	req := pagedRequest()
	res, err := c.Search(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.Cursor = res.Cursor
	// Hold the cursor as an in-flight request would.
	e, err := c.cursors.acquire(req.Cursor, fingerprint(req))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), req); !errors.Is(err, ErrCursorBusy) {
		t.Fatalf("expected ErrCursorBusy, got %v", err)
	}
	if err := c.cursors.release(req.Cursor, e, e.cookie); err != nil {
		t.Fatal(err)
	}
	// Racing continuations: each either reads the next page or is told the
	// cursor is busy (or, after another goroutine read the last page,
	// expired); none corrupts the table.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Search(context.Background(), req)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrCursorBusy), errors.Is(err, ErrCursorExpired):
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok == 0 {
		t.Fatal("no continuation succeeded")
	}
}

func TestCloseReleasesCursorsWithoutLeaks(t *testing.T) {
	f, roots := pagedFixture(t)
	baseline := runtime.NumGoroutine()
	c, err := New(Config{
		Address: f.addr(), Mode: ModeLDAPS, ServerName: "127.0.0.1", RootCAs: roots,
		BindDN: "CN=svc,DC=example,DC=com", BindPassword: "s3cret",
		DialTimeout: 2 * time.Second, TLSTimeout: 2 * time.Second, OperationTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	var cursors []string
	for range 3 {
		res, err := c.Search(context.Background(), pagedRequest())
		if err != nil {
			t.Fatal(err)
		}
		cursors = append(cursors, res.Cursor)
	}
	if f.openConns() != 3 || c.cursors.open() != 3 {
		t.Fatalf("open: server %d, cursors %d", f.openConns(), c.cursors.open())
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c.Close() // idempotent
	waitFor(t, "LDAP connections closed", func() bool { return f.openConns() == 0 })
	req := pagedRequest()
	req.Cursor = cursors[0]
	if _, err := c.Search(context.Background(), req); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("continuation after Close: got %v", err)
	}
	waitFor(t, "goroutines back to baseline", func() bool { return runtime.NumGoroutine() <= baseline })
}

func TestUUIDToGUIDInvertsGUIDToUUID(t *testing.T) {
	want := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	got, err := UUIDToGUID("00112233-4455-6677-8899-aabbccddeeff")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("UUIDToGUID = %x, %v", got, err)
	}
	if u, _ := GUIDToUUID(got); u != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("round trip = %s", u)
	}
	for _, bad := range []string{
		"", "00112233-4455-6677-8899-AABBCCDDEEFF", "00112233445566778899aabbccddeeff",
		"{00112233-4455-6677-8899-aabbccddeeff}", "00112233-4455-6677-8899-aabbccddeef", "00112233-4455-6677-8899-aabbccddeeffa",
		"0011223g-4455-6677-8899-aabbccddeeff", "00112233_4455-6677-8899-aabbccddeeff", "00112233-4455-6677-8899-aabbccddee\x00f",
	} {
		if _, err := UUIDToGUID(bad); err == nil {
			t.Fatalf("UUIDToGUID(%q) accepted", bad)
		}
	}
}
