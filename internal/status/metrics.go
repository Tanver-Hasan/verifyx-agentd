package status

import (
	"slices"
	"sort"
	"time"
)

// Fixed sizes of the in-memory instrumentation. Every buffer is allocated
// once at its full size and overwritten in place, so memory does not grow
// with traffic. Nothing here holds an identity: only durations, times and
// result codes.
const (
	// LatencyWindow is how many recent credential-check durations the
	// percentiles are computed over.
	LatencyWindow = 128
	// RecentLatencies is how many of them the snapshot lists (oldest first)
	// for a sparkline.
	RecentLatencies = 40
	// RoundTripHistory is how many heartbeat round trips are kept.
	RoundTripHistory = 20
	// MaxKeyIDs bounds bridge.jwks.key_ids; MaxKeyIDLength bounds each one.
	MaxKeyIDs      = 16
	MaxKeyIDLength = 128
)

// Latency summarises recent durations in milliseconds. Samples is 0 (and
// the rest 0) when nothing has been measured yet.
type Latency struct {
	Samples int   `json:"samples"`
	P50     int64 `json:"p50"`
	P95     int64 `json:"p95"`
	Max     int64 `json:"max"`
}

// RoundTrip is one heartbeat that received an HTTP response.
type RoundTrip struct {
	At time.Time `json:"at"`
	MS int64     `json:"ms"`
}

// msRing is a fixed-size ring of millisecond values.
type msRing struct {
	buf  []int64
	next int
	n    int
}

func newMSRing(size int) msRing { return msRing{buf: make([]int64, size)} }

func (r *msRing) add(v int64) {
	r.buf[r.next] = v
	r.next = (r.next + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
}

// values returns the stored values, oldest first.
func (r *msRing) values() []int64 {
	out := make([]int64, 0, r.n)
	start := (r.next - r.n + len(r.buf)) % len(r.buf)
	for i := range r.n {
		out = append(out, r.buf[(start+i)%len(r.buf)])
	}
	return out
}

// Percentiles computes the nearest-rank median, 95th percentile and
// maximum of values (milliseconds). It does not modify values.
func Percentiles(values []int64) Latency {
	if len(values) == 0 {
		return Latency{}
	}
	s := slices.Clone(values)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	rank := func(p int) int64 {
		// nearest rank: ceil(p/100 * n), 1-based
		k := (p*len(s) + 99) / 100
		return s[max(1, k)-1]
	}
	return Latency{Samples: len(s), P50: rank(50), P95: rank(95), Max: s[len(s)-1]}
}

// durationMS converts d to whole milliseconds, never negative.
func durationMS(d time.Duration) int64 {
	if d < 0 {
		return 0
	}
	return d.Milliseconds()
}

// code keeps a short machine code ([a-z0-9_], at most 32 bytes); anything
// else becomes "other", so free text never reaches the snapshot.
func code(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 32 {
		return "other"
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return "other"
		}
	}
	return s
}

// keyIDs keeps at most MaxKeyIDs distinct, printable key ids of at most
// MaxKeyIDLength bytes, sorted.
func keyIDs(kids []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, k := range kids {
		if k == "" || len(k) > MaxKeyIDLength || seen[k] {
			continue
		}
		printable := true
		for _, c := range k {
			if c < 0x21 || c > 0x7e {
				printable = false
				break
			}
		}
		if !printable {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > MaxKeyIDs {
		out = out[:MaxKeyIDs]
	}
	return out
}

// HeartbeatRoundTrip records the round-trip time of a heartbeat that got an
// HTTP response (any status). It implements heartbeat.Reporter.
func (r *Registry) HeartbeatRoundTrip(d time.Duration) {
	ms := durationMS(d)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cp.LastRoundTripMS = &ms
	r.roundTrips[r.rtNext] = RoundTrip{At: r.now().UTC(), MS: ms}
	r.rtNext = (r.rtNext + 1) % len(r.roundTrips)
	if r.rtCount < len(r.roundTrips) {
		r.rtCount++
	}
}

func (r *Registry) roundTripsLocked() []RoundTrip {
	out := make([]RoundTrip, 0, r.rtCount)
	start := (r.rtNext - r.rtCount + len(r.roundTrips)) % len(r.roundTrips)
	for i := range r.rtCount {
		out = append(out, r.roundTrips[(start+i)%len(r.roundTrips)])
	}
	return out
}

// TunnelBackoff records how long the supervisor waits before the next start
// of the connector transport. It implements supervisor.Reporter.
func (r *Registry) TunnelBackoff(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sec := int(d.Round(time.Second) / time.Second)
	at := r.now().UTC().Add(d)
	r.tunnel.BackoffSeconds = sec
	r.tunnel.NextStartAt = &at
}

// BridgeDirectoryInfo records what the bridge read from the directory's
// rootDSE: its kind ("active_directory", "ldap") and how many naming
// contexts it publishes. It implements bridge.Reporter.
func (r *Registry) BridgeDirectoryInfo(kind string, namingContexts int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bridge.DirectoryKind = code(kind)
	r.bridge.NamingContexts = max(0, namingContexts)
	r.bridge.DirectoryInfoAt = r.stamp()
}

// SetBridgeGauges sets functions read (without the registry lock held) on
// every snapshot: credential checks in progress, and users the failure
// throttle is currently pausing (a count, never who). Either may be nil.
func (r *Registry) SetBridgeGauges(inFlight, throttledUsers func() int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inFlightGauge = inFlight
	r.throttledGauge = throttledUsers
}
