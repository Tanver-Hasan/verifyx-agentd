package status

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// DefaultEventCapacity is the event ring's default size.
const DefaultEventCapacity = 500

// maxEventStringBytes caps each stored string value.
const maxEventStringBytes = 200

// Event is one recent structured log event kept in memory. Fields holds only
// allow-listed keys (see AllowedEventField) with scalar values.
type Event struct {
	Time   time.Time      `json:"time"`
	Level  string         `json:"level"`
	Event  string         `json:"event"`
	Fields map[string]any `json:"fields,omitempty"`
}

// allowedEventFields is the explicit allow-list of log attribute keys the
// ring stores. Everything else (error text, tokens, passwords, filters, DNs,
// URLs, anything a future log line adds) is dropped. Keys inside a slog
// group are matched by their dotted name, so "x.token" is not "token" and is
// dropped unless listed. Adding a key here is a security decision: it must
// never carry a credential, a directory DN or filter, or a URL with secrets.
var allowedEventFields = map[string]bool{
	"component":            true,
	"connector_id":         true,
	"status":               true,
	"http_status":          true,
	"routes":               true,
	"reason":               true,
	"error_kind":           true,
	"attempt":              true,
	"mode":                 true,
	"ldap_result_code":     true,
	"ldap_tls":             true,
	"count":                true,
	"duration_ms":          true,
	"method":               true,
	"path":                 true,
	"request_id":           true,
	"state":                true,
	"restart_count":        true,
	"exit_reason":          true,
	"backoff":              true,
	"ready":                true,
	"connections":          true,
	"listen":               true,
	"metrics_address":      true,
	"consecutive_failures": true,
	"version":              true,
	"kind":                 true,
	// Console actions: a fixed action name and a fixed outcome code. Never
	// the action's inputs.
	"action":  true,
	"outcome": true,
	// Credential checks: a fixed result code, a boolean and a fixed kind.
	// Never the login, DN or attributes.
	"result":         true,
	"user_found":     true,
	"directory_kind": true,
}

// AllowedEventField reports whether key may be stored in an Event's Fields.
// Readers that re-serialise events (the support bundle) filter with it too.
func AllowedEventField(key string) bool { return allowedEventFields[key] }

var eventNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// EventRing is a fixed-size ring of recent events, safe for concurrent use.
type EventRing struct {
	mu   sync.Mutex
	buf  []Event
	next int
	full bool
}

// NewEventRing returns a ring holding at most capacity events (minimum 1).
func NewEventRing(capacity int) *EventRing {
	return &EventRing{buf: make([]Event, max(capacity, 1))}
}

// Add stores e, overwriting the oldest event when full.
func (r *EventRing) Add(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.next] = e
	r.next++
	if r.next == len(r.buf) {
		r.next = 0
		r.full = true
	}
}

// Events returns a copy of the stored events, oldest first.
func (r *EventRing) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Event
	if r.full {
		out = make([]Event, 0, len(r.buf))
		out = append(out, r.buf[r.next:]...)
		out = append(out, r.buf[:r.next]...)
	} else {
		out = append(make([]Event, 0, r.next), r.buf[:r.next]...)
	}
	for i := range out {
		if out[i].Fields != nil {
			f := make(map[string]any, len(out[i].Fields))
			for k, v := range out[i].Fields {
				f[k] = v
			}
			out[i].Fields = f
		}
	}
	return out
}

// LogHandler wraps next so that every record with an event name also lands
// in the registry's event ring. The event name is the "event" attribute, or
// else the message when it is itself a snake_case event name (the bridge
// logs that way). Records without one are passed to next only.
func (r *Registry) LogHandler(next slog.Handler) slog.Handler {
	return NewEventHandler(next, r.events)
}

// NewEventHandler wraps next to record events into ring (see
// Registry.LogHandler).
func NewEventHandler(next slog.Handler, ring *EventRing) slog.Handler {
	return &eventHandler{next: next, ring: ring}
}

type field struct {
	key   string
	value any
}

type eventHandler struct {
	next   slog.Handler
	ring   *EventRing
	prefix string  // dotted group prefix for attributes added from here on
	fields []field // allow-listed attributes from WithAttrs
	event  string  // "event" attribute from WithAttrs (top level only)
}

func (h *eventHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *eventHandler) Handle(ctx context.Context, rec slog.Record) error {
	event := h.event
	fields := make(map[string]any, len(h.fields))
	for _, f := range h.fields {
		fields[f.key] = f.value
	}
	rec.Attrs(func(a slog.Attr) bool {
		if h.prefix == "" && a.Key == "event" {
			if v := a.Value.Resolve(); v.Kind() == slog.KindString {
				event = v.String()
			}
			return true
		}
		collect(h.prefix, a, func(k string, v any) { fields[k] = v })
		return true
	})
	if event == "" && eventNamePattern.MatchString(rec.Message) {
		event = rec.Message
	}
	if eventNamePattern.MatchString(event) {
		e := Event{Time: rec.Time.UTC(), Level: strings.ToLower(rec.Level.String()), Event: event}
		if len(fields) > 0 {
			e.Fields = fields
		}
		if e.Time.IsZero() {
			e.Time = time.Now().UTC()
		}
		h.ring.Add(e)
	}
	return h.next.Handle(ctx, rec)
}

func (h *eventHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	c.next = h.next.WithAttrs(attrs)
	c.fields = append([]field(nil), h.fields...)
	for _, a := range attrs {
		if h.prefix == "" && a.Key == "event" {
			if v := a.Value.Resolve(); v.Kind() == slog.KindString {
				c.event = v.String()
			}
			continue
		}
		collect(h.prefix, a, func(k string, v any) { c.fields = append(c.fields, field{k, v}) })
	}
	return &c
}

func (h *eventHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.next = h.next.WithGroup(name)
	c.prefix = h.prefix + name + "."
	return &c
}

// collect emits a's allow-listed scalar values, flattening groups into
// dotted keys. Non-scalar values (KindAny) are dropped: their string form is
// not under this package's control.
func collect(prefix string, a slog.Attr, emit func(string, any)) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p = prefix + a.Key + "."
		}
		for _, ga := range v.Group() {
			collect(p, ga, emit)
		}
		return
	}
	key := prefix + a.Key
	if !allowedEventFields[key] {
		return
	}
	switch v.Kind() {
	case slog.KindString:
		emit(key, truncate(v.String()))
	case slog.KindInt64:
		emit(key, v.Int64())
	case slog.KindUint64:
		emit(key, v.Uint64())
	case slog.KindFloat64:
		emit(key, v.Float64())
	case slog.KindBool:
		emit(key, v.Bool())
	case slog.KindDuration:
		emit(key, v.Duration().String())
	case slog.KindTime:
		emit(key, v.Time().UTC().Format(time.RFC3339Nano))
	}
}

func truncate(s string) string {
	if len(s) <= maxEventStringBytes {
		return s
	}
	s = s[:maxEventStringBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
