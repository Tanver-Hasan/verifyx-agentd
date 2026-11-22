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
	"math/big"
	"net"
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

	mu       sync.Mutex
	accepts  int
	received []uint64 // application tags of requests
	paging   [][]byte // cookies received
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
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
}

func (f *fakeLDAP) record(tag uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.received = append(f.received, tag)
}

func (f *fakeLDAP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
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
			f.recordPaging(p)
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

func (f *fakeLDAP) recordPaging(p *ber.Packet) {
	if len(p.Children) < 3 {
		return
	}
	ctrls := make([]ldap.Control, 0)
	for _, c := range p.Children[2].Children {
		if dc, err := ldap.DecodeControl(c); err == nil {
			ctrls = append(ctrls, dc)
		}
	}
	if pc, ok := ldap.FindControl(ctrls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok {
		f.mu.Lock()
		f.paging = append(f.paging, pc.Cookie)
		f.mu.Unlock()
	}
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
	c, err := New(Config{
		Address:          addr,
		Mode:             mode,
		ServerName:       "127.0.0.1",
		RootCAs:          roots,
		BindDN:           "CN=svc,DC=example,DC=com",
		BindPassword:     "s3cret",
		DialTimeout:      2 * time.Second,
		TLSTimeout:       2 * time.Second,
		OperationTimeout: 2 * time.Second,
		ConnectAttempts:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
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
		Attributes: []string{"mail", "objectGUID"}, PageSize: 10, Cookie: []byte("prev"),
		MaxEntries: 10, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(res.Entries) != 1 || string(res.Cookie) != "next-page" {
		t.Fatalf("unexpected result: %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.paging) != 1 || string(f.paging[0]) != "prev" {
		t.Fatalf("paging cookie not sent: %q", f.paging)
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

func TestCookieCodec(t *testing.T) {
	enc := EncodeCookie([]byte{0, 1, 2, 0xff})
	dec, err := DecodeCookie(enc)
	if err != nil || !bytes.Equal(dec, []byte{0, 1, 2, 0xff}) {
		t.Fatalf("round trip failed: %v %v", dec, err)
	}
	for _, bad := range []string{"!!!", string(bytes.Repeat([]byte("A"), 8000))} {
		if _, err := DecodeCookie(bad); err == nil {
			t.Fatalf("accepted %q", bad[:3])
		}
	}
}
