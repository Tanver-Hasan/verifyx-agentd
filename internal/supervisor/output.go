package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
)

// maxLineBytes caps one line of transport output; a longer run of bytes
// without a newline is handled in pieces of this size.
const maxLineBytes = 16 << 10

// lineWriter splits what the transport writes into lines. exec copies each
// stream from its own goroutine, so a lineWriter is used by one goroutine.
type lineWriter struct {
	buf  []byte
	emit func(string)
}

func newLineWriter(emit func(string)) *lineWriter { return &lineWriter{emit: emit} }

func (w *lineWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			w.buf = append(w.buf, p...)
			for len(w.buf) >= maxLineBytes {
				w.emit(string(w.buf[:maxLineBytes]))
				w.buf = append(w.buf[:0], w.buf[maxLineBytes:]...)
			}
			break
		}
		w.buf = append(w.buf, p[:i]...)
		w.emit(string(w.buf))
		w.buf = w.buf[:0]
		p = p[i+1:]
	}
	return n, nil
}

// Flush emits a final line that had no newline.
func (w *lineWriter) Flush() {
	if len(w.buf) > 0 {
		w.emit(string(w.buf))
		w.buf = w.buf[:0]
	}
}

// Transport line kinds.
const (
	lineConnected    = "connected"
	lineDisconnected = "disconnected"
	lineLog          = "log"
)

// transportLine is what the agent understood of one line.
type transportLine struct {
	kind      string
	level     slog.Level
	message   string // scrubbed
	errorText string // scrubbed; the line's "error" field, if any
	connIndex int    // -1 when absent
	location  string
	protocol  string
}

// handleLine turns one line of transport output into agent events:
// "agentd_transport_connected" / "agentd_transport_disconnected" for edge
// connections, "agentd_transport_log" for anything else (its text
// scrubbed of upstream product and company names), at the line's own level.
// The raw line (credential masked) is logged only at debug level, as
// "agentd_transport_output", and handed to RawOutput. Nothing is dropped:
// a line the agent cannot parse is still a log event.
func (s *Supervisor) handleLine(stream, raw string) {
	raw = strings.TrimRight(raw, "\r")
	if strings.TrimSpace(raw) == "" {
		return
	}
	if s.token != "" {
		raw = strings.ReplaceAll(raw, s.token, "[redacted]")
	}
	ctx := context.Background()
	if s.log.Enabled(ctx, slog.LevelDebug) {
		s.log.Debug("transport output", "event", "agentd_transport_output", "stream", stream, "line", raw)
	}
	if s.rawOutput != nil {
		s.rawOutput(raw)
	}
	l := parseTransportLine(raw)
	switch l.kind {
	case lineConnected:
		attrs := []any{"event", "agentd_transport_connected"}
		if l.connIndex >= 0 {
			attrs = append(attrs, "conn_index", l.connIndex)
		}
		if l.location != "" {
			attrs = append(attrs, "location", l.location)
		}
		if l.protocol != "" {
			attrs = append(attrs, "protocol", l.protocol)
		}
		s.log.Info("transport connected to the connector network", attrs...)
	case lineDisconnected:
		attrs := []any{"event", "agentd_transport_disconnected"}
		if l.connIndex >= 0 {
			attrs = append(attrs, "conn_index", l.connIndex)
		}
		if l.errorText != "" {
			attrs = append(attrs, "detail", l.errorText)
		}
		s.log.Warn("transport lost a connection to the connector network", attrs...)
	default:
		attrs := []any{"event", "agentd_transport_log", "stream", stream}
		if l.errorText != "" {
			attrs = append(attrs, "detail", l.errorText)
		}
		s.log.Log(ctx, l.level, "transport: "+l.message, attrs...)
	}
}

// Upstream messages that mark an edge connection being made or lost.
var (
	connectedMessages    = []string{"Registered tunnel connection"}
	disconnectedMessages = []string{"Unregistered tunnel connection", "Connection terminated", "Serve tunnel error"}
)

// consoleLevels maps the upstream text format's level column.
var consoleLevels = map[string]slog.Level{
	"TRC": slog.LevelDebug, "DBG": slog.LevelDebug, "INF": slog.LevelInfo,
	"WRN": slog.LevelWarn, "ERR": slog.LevelError, "FTL": slog.LevelError, "PNC": slog.LevelError,
}

var consoleField = regexp.MustCompile(`\b(connIndex|location|protocol)=(\S+)`)

// parseTransportLine reads the transport's JSON log format (--output json),
// falls back to its text format, and treats anything else as an info-level
// log line.
func parseTransportLine(raw string) transportLine {
	l := transportLine{kind: lineLog, level: slog.LevelInfo, connIndex: -1}
	var doc map[string]any
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") && json.Unmarshal([]byte(trimmed), &doc) == nil {
		msg, _ := doc["message"].(string)
		lvl, _ := doc["level"].(string)
		l.level = jsonLevel(lvl)
		l.message = Scrub(msg)
		if e, ok := doc["error"].(string); ok {
			l.errorText = Scrub(e)
		}
		if f, ok := doc["connIndex"].(float64); ok && f >= 0 && f < 1<<16 {
			l.connIndex = int(f)
		}
		l.location = shortField(doc["location"])
		l.protocol = shortField(doc["protocol"])
		l.kind = classify(msg)
		return l
	}
	// Text format: "<time> <LVL> <message> key=value ...".
	msg := trimmed
	if f := strings.Fields(trimmed); len(f) >= 2 {
		if lvl, ok := consoleLevels[f[1]]; ok {
			l.level = lvl
			msg = strings.TrimSpace(strings.SplitN(trimmed, f[1], 2)[1])
		}
	}
	for _, m := range consoleField.FindAllStringSubmatch(msg, -1) {
		switch m[1] {
		case "connIndex":
			if n, err := strconv.Atoi(m[2]); err == nil && n >= 0 && n < 1<<16 {
				l.connIndex = n
			}
		case "location":
			l.location = shortField(m[2])
		case "protocol":
			l.protocol = shortField(m[2])
		}
	}
	l.kind = classify(msg)
	l.message = Scrub(msg)
	return l
}

func classify(msg string) string {
	for _, m := range connectedMessages {
		if strings.HasPrefix(msg, m) {
			return lineConnected
		}
	}
	for _, m := range disconnectedMessages {
		if strings.HasPrefix(msg, m) {
			return lineDisconnected
		}
	}
	return lineLog
}

func jsonLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "trace", "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error", "fatal", "panic":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

var shortFieldPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// shortField keeps a short code (an edge location such as "sjc01", or a
// protocol such as "quic") and drops anything else.
func shortField(v any) string {
	s, _ := v.(string)
	if !shortFieldPattern.MatchString(s) || Scrub(s) != s {
		return ""
	}
	return s
}

// Scrub patterns, applied in order. Host names that carry the upstream
// names become a neutral marker; the names themselves become the agent's
// vocabulary.
var scrubRules = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?i)(?:[a-z0-9-]+\.)*[a-z0-9-]*(?:cloudflare|argotunnel|cftunnel|trycloudflare)[a-z0-9-]*(?:\.[a-z0-9-]+)+(?::[0-9]+)?(?:/[^\s"'<>]*)?`), "[connector network host]"},
	{regexp.MustCompile(`(?i)(?:cloudflare|argo)\s+tunnel`), "connector transport"},
	{regexp.MustCompile(`(?i)cloudflared`), "transport"},
	{regexp.MustCompile(`(?i)cloudflare(?:,?\s+inc\.?)?`), "connector network"},
	{regexp.MustCompile(`(?i)argotunnel|cftunnel`), "connector network"},
}

// Scrub replaces the upstream product and company names, and host names
// built from them, in a line of transport output with neutral words.
func Scrub(s string) string {
	for _, r := range scrubRules {
		s = r.re.ReplaceAllString(s, r.with)
	}
	return s
}
