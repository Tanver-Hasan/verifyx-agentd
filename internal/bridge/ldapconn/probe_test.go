package ldapconn

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func probeConfig(addr, mode string, p pki) Config {
	return Config{
		Address: addr, Mode: mode, ServerName: "127.0.0.1", RootCAs: p.caPool,
		DialTimeout: 2 * time.Second, TLSTimeout: 2 * time.Second, OperationTimeout: 2 * time.Second,
	}
}

func TestProbeTLSReportsCertificateWithoutBinding(t *testing.T) {
	for _, mode := range []string{ModeLDAPS, ModeStartTLS} {
		t.Run(mode, func(t *testing.T) {
			p := newPKI(t)
			f := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{p.leaf}}, startTLS: mode == ModeStartTLS}
			startFake(t, f)
			info, err := ProbeTLS(context.Background(), probeConfig(f.addr(), mode, p))
			if err != nil {
				t.Fatal(err)
			}
			if info.Subject != "CN=ldap.test" || info.Issuer != "CN=test ca" || info.Version == "" || time.Until(info.NotAfter) <= 0 {
				t.Fatalf("info = %+v", info)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			for _, tag := range f.received {
				if tag == uint64(ldap.ApplicationBindRequest) {
					t.Fatal("ProbeTLS sent a bind")
				}
			}
		})
	}
}

func TestProbeTLSRejectsUntrustedCertificate(t *testing.T) {
	server, other := newPKI(t), newPKI(t)
	f := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{server.leaf}}}
	startFake(t, f)
	if _, err := ProbeTLS(context.Background(), probeConfig(f.addr(), ModeLDAPS, other)); err == nil {
		t.Fatal("certificate from another CA accepted")
	}
	if _, err := ProbeTLS(context.Background(), Config{Mode: "plain"}); err == nil {
		t.Fatal("bad mode accepted")
	}
}

func TestReadBase(t *testing.T) {
	p := newPKI(t)
	f := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{p.leaf}}}
	startFake(t, f)
	c := client(t, f.addr(), ModeLDAPS, p.caPool)
	if err := c.ReadBase(context.Background(), "DC=example,DC=com"); err != nil {
		t.Fatalf("ReadBase: %v", err)
	}

	bad := &fakeLDAP{tlsCfg: &tls.Config{Certificates: []tls.Certificate{p.leaf}}, bindResult: ldap.LDAPResultInvalidCredentials}
	startFake(t, bad)
	c = client(t, bad.addr(), ModeLDAPS, p.caPool)
	if err := c.ReadBase(context.Background(), "DC=example,DC=com"); !errors.Is(err, ErrBindFailed) {
		t.Fatalf("rejected bind = %v", err)
	}
	if c.OpenCursors() != 0 {
		t.Fatal("cursor opened")
	}
}

func TestSinglePageNeverOpensACursor(t *testing.T) {
	f, roots := pagedFixture(t)
	c := client(t, f.addr(), ModeLDAPS, roots)
	req := pagedRequest()
	req.SinglePage = true
	res, err := c.Search(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 1 || !res.More || res.Cursor != "" {
		t.Fatalf("result = %+v", res)
	}
	if c.OpenCursors() != 0 {
		t.Fatal("a single-page search opened a cursor")
	}
	waitFor(t, "connection closed", func() bool { return f.openConns() == 0 })
	req.Cursor = newCursorID()
	if _, err := c.Search(context.Background(), req); !errors.Is(err, ErrCursorMismatch) {
		t.Fatalf("single page with a cursor = %v", err)
	}
}
