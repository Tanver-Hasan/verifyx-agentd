package reqauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOnJWKSFetchReportsEveryAttempt(t *testing.T) {
	f := newFixture(t)
	f.addKey("k2", true)
	var mu sync.Mutex
	var calls [][2]any
	v, err := New(Config{
		Issuer:      f.issuer,
		ConnectorID: connectorID,
		HTTPClient:  f.srv.Client(),
		Now:         func() time.Time { return f.now },
		OnJWKSFetch: func(ok bool, kids []string) {
			mu.Lock()
			calls = append(calls, [2]any{ok, strings.Join(kids, ",")})
			mu.Unlock()
		},
		JWKSMinRefreshInterval: time.Nanosecond,
		JWKSCacheTTL:           time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	if _, err := v.Verify(context.Background(), request(http.MethodGet, "/v1/health", "", tok)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	f.setDown(true)
	f.now = f.now.Add(time.Second)
	_, _ = v.Verify(context.Background(), request(http.MethodGet, "/v1/health", "", f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})))
	mu.Lock()
	defer mu.Unlock()
	if len(calls) < 2 || calls[0][0] != true || strings.Count(calls[0][1].(string), ",") != 1 || !strings.Contains(calls[0][1].(string), "k2") || calls[len(calls)-1] != [2]any{false, ""} {
		t.Fatalf("calls = %v", calls)
	}
}

func TestFetchJWKS(t *testing.T) {
	f := newFixture(t)
	n, err := FetchJWKS(context.Background(), f.issuer, f.srv.Client())
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v (the ML-DSA key must be skipped)", n, err)
	}
	f.setDown(true)
	if _, err := FetchJWKS(context.Background(), f.issuer, f.srv.Client()); err == nil {
		t.Fatal("unavailable JWKS reported ok")
	}
	if _, err := FetchJWKS(context.Background(), "http://issuer.example", nil); err == nil {
		t.Fatal("http issuer accepted")
	}
}

func TestFetchJWKSRefusesRedirect(t *testing.T) {
	f := newFixture(t)
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, f.issuer+JWKSPath, http.StatusFound)
	}))
	t.Cleanup(redirector.Close)
	if _, err := FetchJWKS(context.Background(), redirector.URL, redirector.Client()); err == nil {
		t.Fatal("redirect followed")
	}
}
