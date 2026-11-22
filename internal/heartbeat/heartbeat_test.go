package heartbeat

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recorder struct {
	mu     sync.Mutex
	bodies []map[string]any
	status atomic.Int32
	done   chan struct{}
	want   int
}

func newRecorder(t *testing.T, want int) (*recorder, *httptest.Server) {
	t.Helper()
	rec := &recorder{done: make(chan struct{}), want: want}
	rec.status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/connectors/con_1/heartbeat" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer agt_test" {
			t.Errorf("authorization header = %q", got)
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("heartbeat body is not JSON: %v", err)
		}
		rec.mu.Lock()
		rec.bodies = append(rec.bodies, body)
		n := len(rec.bodies)
		rec.mu.Unlock()
		w.WriteHeader(int(rec.status.Load()))
		if n == rec.want {
			close(rec.done)
		}
	}))
	t.Cleanup(srv.Close)
	return rec, srv
}

func runUntil(t *testing.T, rec *recorder, s *Sender, observe func() Payload) []map[string]any {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		s.Run(ctx, observe)
		close(finished)
	}()
	select {
	case <-rec.done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for heartbeats")
	}
	cancel()
	<-finished
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]map[string]any(nil), rec.bodies[:rec.want]...)
}

func TestHeartbeatReportsVersionAndRouteCount(t *testing.T) {
	rec, srv := newRecorder(t, 1)
	s := New(srv.URL, "con_1", "agt_test", "0.1.0", time.Hour)
	bodies := runUntil(t, rec, s, func() Payload { return Payload{Routes: intPtr(3)} })
	if bodies[0]["version"] != "0.1.0" {
		t.Fatalf("version = %v", bodies[0]["version"])
	}
	if bodies[0]["routes"] != float64(3) {
		t.Fatalf("routes = %v, want 3", bodies[0]["routes"])
	}
	// Only fields the control plane's ConnectorHeartbeatBody accepts.
	for key := range bodies[0] {
		if key != "version" && key != "routes" && key != "agents" {
			t.Fatalf("unexpected heartbeat field %q", key)
		}
	}
}

func TestHeartbeatSendsRouteCountOnlyWhenItChanges(t *testing.T) {
	rec, srv := newRecorder(t, 4)
	s := New(srv.URL, "con_1", "agt_test", "0.1.0", 5*time.Millisecond)
	var calls atomic.Int32
	counts := []int{2, 2, 1, 1}
	bodies := runUntil(t, rec, s, func() Payload {
		i := int(calls.Add(1)) - 1
		if i >= len(counts) {
			i = len(counts) - 1
		}
		return Payload{Routes: intPtr(counts[i])}
	})
	want := []any{float64(2), nil, float64(1), nil}
	for i, body := range bodies {
		if body["version"] != "0.1.0" {
			t.Fatalf("heartbeat %d: version = %v", i, body["version"])
		}
		if body["routes"] != want[i] {
			t.Fatalf("heartbeat %d: routes = %v, want %v", i, body["routes"], want[i])
		}
	}
}

func TestHeartbeatResendsRouteCountAfterRejection(t *testing.T) {
	rec, srv := newRecorder(t, 2)
	rec.status.Store(http.StatusServiceUnavailable)
	s := New(srv.URL, "con_1", "agt_test", "0.1.0", 5*time.Millisecond)
	bodies := runUntil(t, rec, s, func() Payload { return Payload{Routes: intPtr(2)} })
	for i, body := range bodies {
		if body["routes"] != float64(2) {
			t.Fatalf("heartbeat %d: routes = %v; an unrecorded count must be resent", i, body["routes"])
		}
	}
}

func TestHeartbeatDefaultsVersion(t *testing.T) {
	rec, srv := newRecorder(t, 1)
	s := New(srv.URL, "con_1", "agt_test", "", time.Hour)
	bodies := runUntil(t, rec, s, func() Payload { return Payload{} })
	if bodies[0]["version"] != "dev" {
		t.Fatalf("version = %v, want dev", bodies[0]["version"])
	}
}

func intPtr(n int) *int { return &n }
