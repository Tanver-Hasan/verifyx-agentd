package diag

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/healthreport"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

// agentClient returns a status-listener client when an agent runs for the
// state directory, else nil.
func agentClient(ctx context.Context, stateDir string) (*statusapi.Client, *status.Snapshot) {
	if stateDir == "" {
		return nil, nil
	}
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		return nil, nil
	}
	c := statusapi.NewClient(creds)
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snap, err := c.Snapshot(sctx)
	if err != nil {
		return nil, nil
	}
	return c, snap
}

// healthReport is the health object the agent sends to VerifyX, built from
// the snapshot by the one mapping the heartbeat uses. The transport's
// version tag is left out (its wire name carries the upstream project's
// name; the version itself is in status.json as transport_version).
func healthReport(snap status.Snapshot) *heartbeat.Health {
	h := healthreport.Build(snap)
	if h != nil && h.Tunnel != nil {
		t := *h.Tunnel
		t.TransportVersion = ""
		h.Tunnel = &t
	}
	return h
}

// RouteList is agent/routes.json: the persisted route allow-list.
type RouteList struct {
	Readable bool              `json:"readable"`
	Routes   []allowlist.Route `json:"routes"`
}

func routeList(stateDir string) RouteList {
	store := allowlist.NewStore(filepath.Join(stateDir, "routes.json"))
	err := store.Load()
	routes := store.Snapshot()
	sort.Slice(routes, func(i, j int) bool { return routes[i].RouteName < routes[j].RouteName })
	return RouteList{Readable: err == nil, Routes: routes}
}

// Sample is one second of the live capture: counts and states only.
type Sample struct {
	At                time.Time `json:"at"`
	Overall           string    `json:"overall"`
	Reasons           []string  `json:"reasons,omitempty"`
	TunnelState       string    `json:"tunnel_state"`
	TunnelReady       *bool     `json:"tunnel_ready"`
	Connections       int       `json:"connections"`
	HeartbeatFailures int       `json:"heartbeat_consecutive_failures"`
	HeartbeatError    string    `json:"heartbeat_last_error_kind,omitempty"`
	RoutesFailClosed  bool      `json:"routes_fail_closed"`
	LDAPReachable     *bool     `json:"ldap_reachable"`
	InFlightChecks    int       `json:"sign_ins_in_progress"`
	PausedUsers       int       `json:"paused_users"`
	OpenCursors       int       `json:"open_cursors"`
	SignInsDelta      uint64    `json:"sign_ins_since_last_sample"`
	AuthorizedDelta   uint64    `json:"requests_authorized_since_last_sample"`
	DeniedDelta       uint64    `json:"requests_denied_since_last_sample"`
	Error             string    `json:"error,omitempty"`
}

// Capture is agent/live-capture.json.
type Capture struct {
	IntervalSeconds int      `json:"interval_seconds"`
	Samples         []Sample `json:"samples"`
	// Changes lists the moments a state changed (tunnel, connections,
	// heartbeat, overall), the intermittent drops this capture is for.
	Changes []string `json:"changes"`
}

// liveCapture polls the snapshot once per second for d.
func liveCapture(ctx context.Context, c *statusapi.Client, d time.Duration, first *status.Snapshot) Capture {
	cp := Capture{IntervalSeconds: 1, Changes: []string{}}
	prev := first
	deadline := time.Now().Add(d)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return cp
		case <-tick.C:
		}
		sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		snap, err := c.Snapshot(sctx)
		cancel()
		if err != nil {
			cp.Samples = append(cp.Samples, Sample{At: time.Now().UTC(), Error: "status listener did not answer"})
			cp.Changes = append(cp.Changes, time.Now().UTC().Format(time.RFC3339)+" status listener did not answer")
			continue
		}
		s := Sample{
			At: snap.GeneratedAt.UTC(), Overall: snap.Overall.State, Reasons: snap.Overall.Reasons,
			TunnelState: snap.Tunnel.State, TunnelReady: snap.Tunnel.Ready, Connections: snap.Tunnel.Connections,
			HeartbeatFailures: snap.ControlPlane.ConsecutiveFailures, HeartbeatError: snap.ControlPlane.LastErrorKind,
			RoutesFailClosed: snap.Routes.FailClosed, LDAPReachable: snap.Bridge.LDAPReachable,
			InFlightChecks: snap.Bridge.Authentications.InFlight, PausedUsers: snap.Bridge.Authentications.ThrottledUsers,
			OpenCursors: snap.Bridge.OpenCursors,
		}
		if prev != nil {
			s.SignInsDelta = delta(snap.Bridge.Authentications.Total, prev.Bridge.Authentications.Total)
			s.AuthorizedDelta = delta(snap.Bridge.Requests.Authorized, prev.Bridge.Requests.Authorized)
			s.DeniedDelta = delta(snap.Bridge.Requests.Denied, prev.Bridge.Requests.Denied)
			at := s.At.Format(time.RFC3339)
			if snap.Tunnel.State != prev.Tunnel.State {
				cp.Changes = append(cp.Changes, at+" tunnel "+prev.Tunnel.State+" -> "+snap.Tunnel.State)
			}
			if snap.Tunnel.Connections != prev.Tunnel.Connections {
				cp.Changes = append(cp.Changes, at+" connections "+itoa(prev.Tunnel.Connections)+" -> "+itoa(snap.Tunnel.Connections))
			}
			if snap.ControlPlane.ConsecutiveFailures != prev.ControlPlane.ConsecutiveFailures {
				cp.Changes = append(cp.Changes, at+" heartbeat failures "+itoa(prev.ControlPlane.ConsecutiveFailures)+" -> "+itoa(snap.ControlPlane.ConsecutiveFailures))
			}
			if snap.Overall.State != prev.Overall.State {
				cp.Changes = append(cp.Changes, at+" overall "+prev.Overall.State+" -> "+snap.Overall.State)
			}
		}
		cp.Samples = append(cp.Samples, s)
		prev = snap
	}
	return cp
}

func delta(now, before uint64) uint64 {
	if now < before {
		return 0
	}
	return now - before
}

func itoa(n int) string { return strconv.Itoa(n) }
