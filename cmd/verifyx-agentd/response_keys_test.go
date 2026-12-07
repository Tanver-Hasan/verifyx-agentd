package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// heartbeatOnce sends one heartbeat with the ring's keys to a control plane
// answering bridge_response_keys = answer, through the same hook run uses.
func heartbeatOnce(t *testing.T, reg *status.Registry, ring *respkey.Ring, hook func([]string, string), answer string) {
	t.Helper()
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"ok":true,"health":"stored","bridge_response_keys":"`+answer+`"}`)
	}))
	defer cp.Close()
	s := heartbeat.New(cp.URL, "con_1", "agt_test", "1.0.0", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	s.SetResponseKeysHook(func(kids []string, result string) {
		hook(kids, result)
		once.Do(cancel)
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, func() heartbeat.Payload {
			if err := ring.Refresh(); err != nil {
				t.Error(err)
			}
			reportResponseKeys(reg, ring)
			return heartbeat.Payload{BridgeResponseKeys: heartbeatResponseKeys(ring.Keys())}
		})
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("no heartbeat answer")
	}
}

// The bridge signs only with a key the control plane confirmed: the current
// key on a first start, the previous key after "bridge key rotate" until a
// heartbeat answer accepts the new kid, and not after a "rejected" answer.
func TestResponseSigningKeyFollowsHeartbeatAnswers(t *testing.T) {
	path := filepath.Join(t.TempDir(), respkey.FileName)
	ring, err := respkey.LoadOrCreate(path, respkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reg := status.New(status.Config{})
	reportResponseKeys(reg, ring)
	hook := responseKeysHook(reg, ring)
	first := ring.Current().KID
	// First start, nothing confirmed: the current key signs.
	if ring.SigningKID() != first || reg.Snapshot().Bridge.ResponseKey.SigningKID != first {
		t.Fatalf("first start signs with %s", ring.SigningKID())
	}
	heartbeatOnce(t, reg, ring, hook, heartbeat.KeysResultStored)

	if _, err := respkey.Rotate(path, respkey.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := ring.Refresh(); err != nil {
		t.Fatal(err)
	}
	second := ring.Current().KID
	if ring.SigningKID() != first {
		t.Fatalf("before confirmation signs with %s, want the previous key %s", ring.SigningKID(), first)
	}
	for _, answer := range []string{heartbeat.KeysResultRejected, heartbeat.KeysResultAbsent, heartbeat.KeysResultCleared, "something-new"} {
		heartbeatOnce(t, reg, ring, hook, answer)
		if ring.SigningKID() != first || reg.Snapshot().Bridge.ResponseKey.SigningKID != first {
			t.Fatalf("after %q signs with %s", answer, ring.SigningKID())
		}
	}
	heartbeatOnce(t, reg, ring, hook, heartbeat.KeysResultStored)
	if ring.SigningKID() != second || reg.Snapshot().Bridge.ResponseKey.SigningKID != second {
		t.Fatalf("after stored signs with %s, want %s", ring.SigningKID(), second)
	}

	// "unchanged" confirms too.
	if _, err := respkey.Rotate(path, respkey.Options{}); err != nil {
		t.Fatal(err)
	}
	heartbeatOnce(t, reg, ring, hook, heartbeat.KeysResultUnchanged)
	if third := ring.Current().KID; ring.SigningKID() != third {
		t.Fatalf("after unchanged signs with %s, want %s", ring.SigningKID(), third)
	}
}
