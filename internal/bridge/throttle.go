package bridge

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"sync"
	"time"
)

// throttleCapacity bounds the per-user failure table.
const throttleCapacity = 10000

// failureThrottle counts consecutive failed binds per resolved user DN and
// refuses further attempts for a cool-down once a user reaches the budget's
// MaxFailures within the window, without contacting the directory. It
// protects the directory's own lockout counter from being driven through
// the bridge. The budget (failures and cool-down) is passed with each
// attempt, because it depends on the user's lockout policy
// (Config.EffectiveBudget).
//
// Entries are keyed by SHA-256 over a per-process random salt and the
// lower-cased DN, so the table never holds a DN. Attempts in flight count
// toward the limit, so concurrent guesses cannot overshoot it.
type failureThrottle struct {
	mu       sync.Mutex
	window   time.Duration
	capacity int
	salt     [32]byte
	now      func() time.Time
	entries  map[[32]byte]*throttleEntry
}

type throttleEntry struct {
	failures    int
	first       time.Time
	lockedUntil time.Time
	inflight    int
	last        time.Time
}

func newFailureThrottle(window time.Duration, now func() time.Time) *failureThrottle {
	t := &failureThrottle{window: window, capacity: throttleCapacity, now: now,
		entries: make(map[[32]byte]*throttleEntry)}
	_, _ = rand.Read(t.salt[:])
	return t
}

func (t *failureThrottle) key(dn string) [32]byte {
	h := sha256.New()
	h.Write(t.salt[:])
	h.Write([]byte(strings.ToLower(dn)))
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// begin admits one attempt for k, or returns how long to wait. An admitted
// attempt must be finished with end.
func (t *failureThrottle) begin(k [32]byte, b Budget) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	e := t.entries[k]
	if e == nil {
		if len(t.entries) >= t.capacity && !t.evictLocked(now) {
			// Full of users in cool-down or mid-attempt: refuse rather than
			// forget a cool-down (fail safe for the directory).
			return b.Cooldown, false
		}
		e = &throttleEntry{}
		t.entries[k] = e
	}
	if now.Before(e.lockedUntil) {
		return e.lockedUntil.Sub(now), false
	}
	if e.failures > 0 && now.Sub(e.first) > t.window {
		e.failures = 0
	}
	if e.failures+e.inflight >= b.MaxFailures {
		return time.Second, false
	}
	e.inflight++
	e.last = now
	return 0, true
}

// end records an admitted attempt's outcome: failed (wrong password)
// counts toward the limit, succeeded clears the user's record.
func (t *failureThrottle) end(k [32]byte, failed, succeeded bool, b Budget) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[k]
	if e == nil {
		return
	}
	if e.inflight > 0 {
		e.inflight--
	}
	now := t.now()
	switch {
	case succeeded:
		delete(t.entries, k)
		return
	case failed:
		if e.failures == 0 || now.Sub(e.first) > t.window {
			e.failures = 0
			e.first = now
		}
		e.failures++
		if e.failures >= b.MaxFailures {
			e.lockedUntil = now.Add(b.Cooldown)
			e.failures = 0
		}
	}
	if e.failures == 0 && e.inflight == 0 && !now.Before(e.lockedUntil) {
		delete(t.entries, k)
	}
}

// evictLocked drops the least recently used entry that is neither in
// cool-down nor mid-attempt. It reports whether it freed a slot.
func (t *failureThrottle) evictLocked(now time.Time) bool {
	var oldest [32]byte
	var oldestAt time.Time
	found := false
	for k, e := range t.entries {
		if e.inflight > 0 || now.Before(e.lockedUntil) {
			continue
		}
		if !found || e.last.Before(oldestAt) {
			oldest, oldestAt, found = k, e.last, true
		}
	}
	if found {
		delete(t.entries, oldest)
	}
	return found
}

func (t *failureThrottle) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// rateGate bounds verification concurrency and rate (a token bucket that
// holds up to ratePerMinute tokens and refills at ratePerMinute per minute).
type rateGate struct {
	sem chan struct{}

	mu     sync.Mutex
	tokens float64
	cap    float64
	perSec float64
	last   time.Time
	now    func() time.Time
}

func newRateGate(maxConcurrent, ratePerMinute int, now func() time.Time) *rateGate {
	return &rateGate{
		sem: make(chan struct{}, maxConcurrent), tokens: float64(ratePerMinute), cap: float64(ratePerMinute),
		perSec: float64(ratePerMinute) / 60, last: now(), now: now,
	}
}

// acquire returns a release function, or "rate_limited" / "busy".
func (g *rateGate) acquire() (func(), string) {
	g.mu.Lock()
	now := g.now()
	g.tokens = min(g.cap, g.tokens+now.Sub(g.last).Seconds()*g.perSec)
	g.last = now
	if g.tokens < 1 {
		g.mu.Unlock()
		return nil, "rate_limited"
	}
	g.tokens--
	g.mu.Unlock()
	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, ""
	default:
		return nil, "busy"
	}
}

// paused counts the users in cool-down now (a count; the table holds no DN).
func (t *failureThrottle) paused() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	n := 0
	for _, e := range t.entries {
		if now.Before(e.lockedUntil) {
			n++
		}
	}
	return n
}

// inFlight is the number of credential checks holding a concurrency slot.
func (g *rateGate) inFlight() int { return len(g.sem) }

// InFlightChecks reports the credential checks running now.
func (s *Server) InFlightChecks() int { return s.gate.inFlight() }

// PausedUsers reports how many users the failure throttle is pausing now
// (a count only; the throttle keys users by a salted hash, never a DN).
func (s *Server) PausedUsers() int { return s.throttle.paused() }
