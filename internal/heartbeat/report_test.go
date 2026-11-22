package heartbeat

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

type resultLog struct {
	mu      sync.Mutex
	results [][2]any
}

func (l *resultLog) HeartbeatResult(httpStatus int, errKind string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.results = append(l.results, [2]any{httpStatus, errKind})
}

func (l *resultLog) wait(t *testing.T, n int) [][2]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		got := append([][2]any(nil), l.results...)
		l.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d results, want %d", len(got), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func runReporting(t *testing.T, s *Sender) (*resultLog, context.CancelFunc) {
	t.Helper()
	log := &resultLog{}
	s.SetReporter(log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx, func() Payload { return Payload{} })
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return log, cancel
}

func TestHeartbeatReportsSuccessAndRejection(t *testing.T) {
	rec, srv := newRecorder(t, 2)
	rec.status.Store(http.StatusOK)
	s := New(srv.URL, "con_1", "agt_test", "0.1.0", 20*time.Millisecond)
	log, _ := runReporting(t, s)
	got := log.wait(t, 1)
	if got[0] != [2]any{200, ""} {
		t.Fatalf("first result = %v", got[0])
	}
	rec.status.Store(http.StatusServiceUnavailable)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got = log.wait(t, 1)
		if got[len(got)-1] == [2]any{503, "http_status"} {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("results = %v", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHeartbeatReportsNetworkFailureKind(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	s := New("http://"+addr, "con_1", "agt_test", "0.1.0", time.Hour)
	log, _ := runReporting(t, s)
	if got := log.wait(t, 1); got[0] != [2]any{0, "connect_failed"} {
		t.Fatalf("result = %v", got[0])
	}
}
