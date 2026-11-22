package tunnelhealth

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeMetrics stands in for cloudflared's metrics listener.
func fakeMetrics(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestCheck(t *testing.T) {
	client := NewClient()
	cases := []struct {
		name   string
		status int
		body   string
		ready  *bool
		conns  int
		kind   string
	}{
		{"ready", 200, `{"status":200,"readyConnections":4,"connectorId":"8c7b3a2e-1111-4222-8333-944455556666"}`, ptr(true), 4, ""},
		{"not ready", 503, `{"status":503,"readyConnections":0,"connectorId":"8c7b3a2e-1111-4222-8333-944455556666"}`, ptr(false), 0, ""},
		{"200 with zero connections", 200, `{"status":200,"readyConnections":0}`, ptr(false), 0, ""},
		{"malformed json", 200, `{"status":200,"readyConn`, nil, 0, KindMalformed},
		{"unknown shape", 200, `{"ok":true}`, nil, 0, KindMalformed},
		{"wrong type", 200, `{"readyConnections":"four"}`, nil, 0, KindMalformed},
		{"negative", 200, `{"readyConnections":-1}`, nil, 0, KindMalformed},
		{"array", 200, `[1,2,3]`, nil, 0, KindMalformed},
		{"unexpected status", 500, `oops`, nil, 0, KindUnexpectedStatus},
		{"oversized", 200, `{"readyConnections":1,"x":"` + strings.Repeat("a", maxBodyBytes) + `"}`, nil, 0, KindMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Check(context.Background(), client, fakeMetrics(t, tc.status, tc.body))
			if got.ErrorKind != tc.kind || got.Connections != tc.conns || !sameBool(got.Ready, tc.ready) {
				t.Fatalf("got %+v ready=%v", got, deref(got.Ready))
			}
		})
	}
}

func TestCheckUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	got := Check(context.Background(), NewClient(), addr)
	if got.Ready != nil || got.ErrorKind != KindUnreachable {
		t.Fatalf("got %+v", got)
	}
}

func TestCheckRefusesNonLoopbackAndEmpty(t *testing.T) {
	for addr, kind := range map[string]string{
		"":                KindNoAddress,
		"10.0.0.1:20241":  KindNotLoopback,
		"localhost:20241": KindNotLoopback, // IP literals only: no resolution
		"example.com:80":  KindNotLoopback,
		"127.0.0.1":       KindNotLoopback,
	} {
		if got := Check(context.Background(), NewClient(), addr); got.ErrorKind != kind || got.Ready != nil {
			t.Errorf("%q: got %+v", addr, got)
		}
	}
}

func TestCheckDoesNotFollowRedirects(t *testing.T) {
	target := fakeMetrics(t, 200, `{"readyConnections":2}`)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+target+"/ready", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)
	got := Check(context.Background(), NewClient(), redirect.Listener.Addr().String())
	if got.Ready != nil || got.ErrorKind != KindUnexpectedStatus {
		t.Fatalf("redirect followed: %+v", got)
	}
}

func TestPollReportsAndStops(t *testing.T) {
	addr := fakeMetrics(t, 200, `{"readyConnections":1}`)
	var mu sync.Mutex
	var results []Result
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	calls := 0
	go func() {
		defer close(done)
		Poll(ctx, func() string {
			mu.Lock()
			defer mu.Unlock()
			calls++
			if calls == 1 {
				return "" // cloudflared not started yet: skipped
			}
			return addr
		}, time.Millisecond, 5*time.Millisecond, func(r Result) {
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("poller did not report")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("poller did not stop")
	}
	mu.Lock()
	defer mu.Unlock()
	if results[0].Ready == nil || !*results[0].Ready || results[0].Connections != 1 {
		t.Fatalf("results = %+v", results)
	}
}

func ptr(b bool) *bool { return &b }

func sameBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
