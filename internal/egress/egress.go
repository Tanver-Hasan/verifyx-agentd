// Package egress builds the HTTP clients the agent uses to reach the VerifyX
// control plane and tenant issuers, and classifies their failures.
//
// Every outbound HTTP client honours HTTPS_PROXY, HTTP_PROXY and NO_PROXY
// (and their lower-case forms) through http.ProxyFromEnvironment. Building
// the clients here keeps that true if the transport is ever customised. The
// LDAP connections and cloudflared's own traffic do not use these clients.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

// shared is the one transport for outbound HTTPS, so connections are reused
// across heartbeats and route syncs.
var shared = newTransport()

func newTransport() *http.Transport {
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		t := def.Clone()
		t.Proxy = http.ProxyFromEnvironment
		return t
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// Client returns an HTTP client with the given overall timeout on the shared
// proxy-aware transport.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Transport: shared, Timeout: timeout}
}

// proxyFunc is http.ProxyFromEnvironment; tests replace it.
var proxyFunc = http.ProxyFromEnvironment

// ProxyFor reports which proxy the agent's HTTP clients would use for
// target: "" for a direct connection, otherwise the proxy as
// scheme://host:port. Credentials in the proxy URL are never returned.
func ProxyFor(target string) (string, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "", errors.New("not an absolute URL")
	}
	p, err := proxyFunc(&http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}})
	if err != nil {
		return "", errors.New("proxy setting is not a valid URL")
	}
	if p == nil {
		return "", nil
	}
	return (&url.URL{Scheme: p.Scheme, Host: p.Host}).String(), nil
}

// ErrorKind maps a transport error to a short, stable code that is safe to
// log and to show in status output: it never carries a URL, host name or
// server text.
func ErrorKind(err error) string {
	if err == nil {
		return ""
	}
	var (
		dnsErr      *net.DNSError
		certErr     *tls.CertificateVerificationError
		unknownCA   x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		invalidCert x509.CertificateInvalidError
		recordErr   tls.RecordHeaderError
		opErr       *net.OpError
		netErr      net.Error
	)
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &unknownCA), errors.As(err, &hostErr),
		errors.As(err, &invalidCert), errors.As(err, &recordErr):
		return "tls"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return "connect_failed"
	case errors.As(err, &opErr) && opErr.Op == "proxyconnect":
		return "proxy_failed"
	}
	return "network"
}

// DiagnosticClient returns a client for one diagnostic request ("diag"):
// the same proxy rule as Client, certificate verification always on, but a
// fresh transport without keep-alives, so every request makes its own
// DNS lookup, connection and TLS handshake that the caller can time.
// roots nil means the system roots (tests pass their own). It never
// follows redirects.
func DiagnosticClient(timeout time.Duration, roots *x509.CertPool) *http.Client {
	t := newTransport()
	t.DisableKeepAlives = true
	t.ForceAttemptHTTP2 = false
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	return &http.Client{
		Transport:     t,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
