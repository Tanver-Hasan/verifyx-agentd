package status

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestEventRingKeepsNewestInOrder(t *testing.T) {
	r := NewEventRing(3)
	if got := r.Events(); len(got) != 0 {
		t.Fatalf("empty ring returned %v", got)
	}
	for i, name := range []string{"a", "b", "c", "d", "e"} {
		r.Add(Event{Event: name, Fields: map[string]any{"count": i}})
	}
	got := r.Events()
	if len(got) != 3 || got[0].Event != "c" || got[1].Event != "d" || got[2].Event != "e" {
		t.Fatalf("events = %+v", got)
	}
	got[0].Fields["count"] = 99
	if r.Events()[0].Fields["count"] != 2 {
		t.Fatal("Events shares field maps with the ring")
	}
}

func TestDefaultCapacityIs500(t *testing.T) {
	r, _ := newTestRegistry()
	for range 600 {
		r.Ring().Add(Event{Event: "x"})
	}
	if DefaultEventCapacity != 500 {
		t.Fatalf("DefaultEventCapacity = %d", DefaultEventCapacity)
	}
	if n := len(r.Events()); n != DefaultEventCapacity {
		t.Fatalf("ring holds %d", n)
	}
}

func newLogger(t *testing.T) (*slog.Logger, *EventRing, *bytes.Buffer) {
	t.Helper()
	ring := NewEventRing(50)
	var out bytes.Buffer
	return slog.New(NewEventHandler(slog.NewJSONHandler(&out, nil), ring)), ring, &out
}

func TestHandlerRecordsEventsAndPassesThrough(t *testing.T) {
	log, ring, out := newLogger(t)
	log.Info("route allow-list synced", "event", "agentd_routes_synced", "connector_id", "conn_abc", "routes", 3)
	log.With("component", "directory_bridge").Warn("bridge_auth_denied", "reason", "bad_aud", "path", "/v1/search")
	log.Info("free text without an event") // not recorded
	log.Debug("debug_event")               // below the next handler's level

	got := ring.Events()
	if len(got) != 2 {
		t.Fatalf("events = %+v", got)
	}
	if got[0].Event != "agentd_routes_synced" || got[0].Level != "info" || got[0].Fields["routes"] != int64(3) || got[0].Fields["connector_id"] != "conn_abc" {
		t.Fatalf("first = %+v", got[0])
	}
	if got[1].Event != "bridge_auth_denied" || got[1].Level != "warn" || got[1].Fields["component"] != "directory_bridge" || got[1].Fields["reason"] != "bad_aud" {
		t.Fatalf("second = %+v", got[1])
	}
	if got[0].Time.IsZero() {
		t.Fatal("event has no time")
	}
	if !strings.Contains(out.String(), "free text without an event") || strings.Count(out.String(), "\n") != 3 {
		t.Fatalf("next handler output = %s", out.String())
	}
}

// TestHandlerNeverStoresSecrets: a careless log line that carries secrets
// under any key not on the allow-list must not put them into the ring.
func TestHandlerNeverStoresSecrets(t *testing.T) {
	log, ring, _ := newLogger(t)
	secrets := map[string]string{
		"token":         "SECRET-TUNNEL-TOKEN-1",
		"tunnel_token":  "SECRET-TUNNEL-TOKEN-2",
		"agent_token":   "SECRET-AGENT-TOKEN-3",
		"password":      "SECRET-PASSWORD-4",
		"bind_password": "SECRET-PASSWORD-5",
		"authorization": "Bearer SECRET-JWT-6",
		"filter":        "(sAMAccountName=SECRET-FILTER-7)",
		"dn":            "CN=SECRET-DN-8,DC=corp,DC=example",
		"bind_dn":       "CN=SECRET-DN-9,DC=corp,DC=example",
		"error":         "dial https://u:SECRET-URL-10@cp.example",
		"url":           "https://cp.example/?t=SECRET-URL-11",
	}
	var args []any
	args = append(args, "event", "careless_event")
	for k, v := range secrets {
		args = append(args, k, v)
	}
	log.Error("careless_event", args...)
	// Secrets via WithAttrs, inside a group, and as a non-scalar value.
	log.With("token", "SECRET-WITH-12").WithGroup("req").Info("grouped_event",
		"authorization", "SECRET-GROUP-13", "status", 200,
		slog.Group("inner", "dn", "SECRET-GROUP-14"))
	log.Info("any_event", "status", struct{ Token string }{"SECRET-ANY-15"}, "reason", errors.New("SECRET-ERR-16"))

	raw, err := json.Marshal(ring.Events())
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"SECRET", "Bearer"} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Fatalf("ring contains %q: %s", needle, raw)
		}
	}
	events := ring.Events()
	for _, e := range events {
		for k := range secrets {
			if _, ok := e.Fields[k]; ok {
				t.Fatalf("ring kept key %q: %s", k, raw)
			}
		}
	}
	if len(events) != 3 || events[0].Event != "careless_event" || events[1].Event != "grouped_event" {
		t.Fatalf("events = %s", raw)
	}
	// "req.status" is not on the allow-list even though "status" is.
	if _, ok := events[1].Fields["req.status"]; ok {
		t.Fatalf("grouped key admitted: %+v", events[1].Fields)
	}
}

func TestHandlerCapsStringsAndRejectsBadEventNames(t *testing.T) {
	log, ring, _ := newLogger(t)
	log.Info("x", "event", "Not An Event")
	log.Info("x", "event", "ok_event", "reason", strings.Repeat("r", 1000), "backoff", 2*time.Second, "ready", true)
	got := ring.Events()
	if len(got) != 1 {
		t.Fatalf("events = %+v", got)
	}
	if s, _ := got[0].Fields["reason"].(string); len(s) != maxEventStringBytes {
		t.Fatalf("reason length = %d", len(s))
	}
	if got[0].Fields["backoff"] != "2s" || got[0].Fields["ready"] != true {
		t.Fatalf("fields = %+v", got[0].Fields)
	}
}

func TestAllowedEventField(t *testing.T) {
	for _, k := range []string{"token", "password", "authorization", "filter", "dn", "error", "bind_dn", "url"} {
		if AllowedEventField(k) {
			t.Errorf("%q is allow-listed", k)
		}
	}
	if !AllowedEventField("connector_id") || !AllowedEventField("reason") {
		t.Fatal("expected keys missing")
	}
}
