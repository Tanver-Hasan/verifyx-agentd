package status

import (
	"sort"
	"time"
)

// LivenessFactor: a loop that has not ticked for more than this many of its
// intervals is stuck. The supervisor ticks every 15 s, the heartbeat and
// route-sync loops every 30 s, so they are stuck after 60 s and 120 s.
const LivenessFactor = 4

// Loop names.
const (
	LoopSupervisor = "supervisor"
	LoopHeartbeat  = "heartbeat"
	LoopRouteSync  = "route_sync"
)

type loopState struct {
	interval time.Duration
	last     time.Time
}

// ExpectLoop registers a loop that ticks every interval. Until its first
// tick it counts from the registration time.
func (r *Registry) ExpectLoop(name string, interval time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loops[name] = &loopState{interval: interval, last: r.now()}
}

// LoopTick records that a loop is alive. Ticks for unregistered loops are
// ignored.
func (r *Registry) LoopTick(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l, ok := r.loops[name]; ok {
		l.last = r.now()
	}
}

func (r *Registry) stuckLocked(now time.Time) []string {
	stuck := []string{}
	for name, l := range r.loops {
		if now.Sub(l.last) > LivenessFactor*l.interval {
			stuck = append(stuck, name)
		}
	}
	sort.Strings(stuck)
	return stuck
}

// StuckLoops lists the loops that have not ticked in time.
func (r *Registry) StuckLoops() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stuckLocked(r.now())
}

// Live reports whether every registered loop is ticking: the liveness
// ("restart me" when false) behind /healthz and "status --live". It says
// nothing about whether the control plane, the tunnel or the directory work;
// that is readiness (overall).
func (r *Registry) Live() bool { return len(r.StuckLoops()) == 0 }
