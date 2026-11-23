package status

import (
	"sync"
	"unicode/utf8"
)

// Transport debug lines: the connector transport's raw output, kept only
// when the agent runs at the debug log level (cmd/verifyx-agentd wires
// supervisor.Config.RawOutput to AddTransportDebugLine only then). They are
// the transport's own words, so they are served only behind the status
// token (/debug/transport) and written to the support bundle in its
// separate debug/ section, never into the snapshot or the event ring.
const (
	// TransportDebugCapacity bounds the kept lines.
	TransportDebugCapacity = 300
	// maxDebugLineBytes caps each kept line.
	maxDebugLineBytes = 2048
)

type lineRing struct {
	mu   sync.Mutex
	buf  []string
	next int
	full bool
}

func (r *lineRing) add(s string) {
	if len(s) > maxDebugLineBytes {
		s = s[:maxDebugLineBytes]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buf == nil {
		r.buf = make([]string, TransportDebugCapacity)
	}
	r.buf[r.next] = s
	r.next++
	if r.next == len(r.buf) {
		r.next = 0
		r.full = true
	}
}

func (r *lineRing) lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.full {
		return append(append(make([]string, 0, len(r.buf)), r.buf[r.next:]...), r.buf[:r.next]...)
	}
	return append([]string{}, r.buf[:r.next]...)
}

// AddTransportDebugLine keeps one raw line of transport output (see the
// comment above).
func (r *Registry) AddTransportDebugLine(line string) { r.debug.add(line) }

// TransportDebugLines returns the kept raw transport lines, oldest first;
// empty unless the agent runs at the debug log level.
func (r *Registry) TransportDebugLines() []string { return r.debug.lines() }
