package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// proxyRequests records the hosts the test proxy was asked for.
var (
	proxyMu    sync.Mutex
	proxyHosts []string
	proxyAddr  string
)

// TestMain starts a forward proxy and points HTTP_PROXY at it before any
// request is made: http.ProxyFromEnvironment reads the environment once per
// process.
func TestMain(m *testing.M) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyMu.Lock()
		proxyHosts = append(proxyHosts, r.URL.Host)
		proxyMu.Unlock()
		_, _ = io.WriteString(w, "via proxy")
	}))
	proxyAddr = proxy.Listener.Addr().String()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "REQUEST_METHOD"} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv("HTTP_PROXY", "http://"+proxyAddr)
	_ = os.Setenv("HTTPS_PROXY", "http://agent:proxy-secret-pw@proxy.corp.example:3128")
	_ = os.Setenv("NO_PROXY", "direct.example")
	code := m.Run()
	proxy.Close()
	os.Exit(code)
}

func TestClientHonoursProxyEnvironment(t *testing.T) {
	res, err := Client(5 * time.Second).Get("http://control-plane.invalid/connectors/c1/heartbeat")
	if err != nil {
		t.Fatalf("request through proxy failed: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "via proxy" {
		t.Fatalf("body = %q", body)
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if len(proxyHosts) == 0 || proxyHosts[len(proxyHosts)-1] != "control-plane.invalid" {
		t.Fatalf("proxy saw %v", proxyHosts)
	}
}

func TestProxyForRedactsCredentialsAndHonoursNoProxy(t *testing.T) {
	got, err := ProxyFor("https://api.verify.example/")
	if err != nil {
		t.Fatal(err)
	}
	if got != "http://proxy.corp.example:3128" {
		t.Fatalf("got %q", got)
	}
	if strings.Contains(got, "proxy-secret-pw") || strings.Contains(got, "agent") {
		t.Fatalf("credentials leaked: %q", got)
	}
	if got, _ := ProxyFor("https://direct.example/x"); got != "" {
		t.Fatalf("NO_PROXY host proxied via %q", got)
	}
	if got, _ := ProxyFor("http://cp.example/"); got != "http://"+proxyAddr {
		t.Fatalf("http proxy = %q", got)
	}
	if _, err := ProxyFor("not a url"); err == nil {
		t.Fatal("relative URL accepted")
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestErrorKind(t *testing.T) {
	cases := map[string]error{
		"":               nil,
		"timeout":        fmt.Errorf("wrap: %w", context.DeadlineExceeded),
		"canceled":       context.Canceled,
		"dns":            &net.DNSError{Err: "no such host", Name: "x.invalid"},
		"connect_failed": &net.OpError{Op: "dial", Err: errors.New("connection refused")},
		"network":        errors.New("something else"),
	}
	for want, err := range cases {
		if got := ErrorKind(err); got != want {
			t.Errorf("ErrorKind(%v) = %q, want %q", err, got, want)
		}
	}
	if got := ErrorKind(&net.OpError{Op: "read", Err: timeoutErr{}}); got != "timeout" {
		t.Errorf("net timeout = %q", got)
	}
	// A real refused connection.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	_, err = Client(2 * time.Second).Get("http://" + addr + "/")
	if got := ErrorKind(err); got != "connect_failed" {
		t.Errorf("refused connection = %q (%v)", got, err)
	}
}
