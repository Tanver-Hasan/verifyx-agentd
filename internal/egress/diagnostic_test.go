package egress

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// DiagnosticClient verifies certificates (system roots, or the pool given),
// never keeps a connection for reuse and never follows a redirect.
func TestDiagnosticClient(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	if _, err := DiagnosticClient(5*time.Second, nil).Get(srv.URL); err == nil {
		t.Fatal("an untrusted certificate was accepted")
	} else {
		var cve *tls.CertificateVerificationError
		if !errors.As(err, &cve) {
			t.Fatalf("err = %v", err)
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := DiagnosticClient(5*time.Second, pool)
	for range 2 {
		res, err := c.Get(srv.URL)
		if err != nil || res.StatusCode != http.StatusNoContent {
			t.Fatalf("%v %v", res, err)
		}
		_ = res.Body.Close()
	}
	res, err := c.Get(srv.URL + "/redirect")
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("redirect: %v %v", res, err)
	}
	_ = res.Body.Close()
	if conns.Load() < 4 { // the refused handshake, two requests, the redirect
		t.Fatalf("connections were reused: %d", conns.Load())
	}
}
