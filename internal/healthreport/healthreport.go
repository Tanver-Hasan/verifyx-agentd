// Package healthreport turns a status snapshot into the heartbeat's health
// object, clamped and sanitised to the control plane's contract (see package
// heartbeat). Every value is forced into its bound before it leaves the
// agent, whatever the control plane would accept.
//
// It sends only what the contract names: overall state and reason codes,
// uptime, os and arch, tunnel readiness, route counts, bridge state counts,
// and clock skew. Never paths, host names, DNs, the connector id, error text
// or anything else from the snapshot.
package healthreport

import (
	"regexp"
	"strings"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// Contract bounds.
const (
	MaxReasons        = 16
	MaxUptimeSeconds  = 315360000
	MaxShortString    = 32
	MaxConnections    = 64
	MaxRouteCount     = 1024
	MaxOpenCursors    = 100000
	MaxDeniedRequests = 1000000000
	MaxSkewSeconds    = 86400
)

var reasonPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func clamp(v, lo, hi int64) int64 {
	return max(lo, min(v, hi))
}

func clampInt(v, hi int) int { return int(clamp(int64(v), 0, int64(hi))) }

// Build maps s to the contract's health object.
//
// overall and reasons come from status.Evaluate, except that
// heartbeat_failing is never sent: the control plane can only receive it in
// a heartbeat that just succeeded, so it is stale by definition. If it was
// the only reason, overall is sent as "ok".
//
// The route proxy's state (status route_proxy, reason
// route_proxy_not_forwarding) is not sent either: the control plane's schema
// has no field for it yet, and a new field needs a control-plane change
// first. When it does, add health.routes.enforcing here and in the contract
// test together.
func Build(s status.Snapshot) *heartbeat.Health {
	h := &heartbeat.Health{}
	h.Overall, h.Reasons = overall(status.Evaluate(s))

	up := clamp(s.Agent.UptimeSeconds, 0, MaxUptimeSeconds)
	h.UptimeSeconds = &up
	h.OS = heartbeat.Printable(s.Agent.OS, MaxShortString)
	h.Arch = heartbeat.Printable(s.Agent.Arch, MaxShortString)

	t := &heartbeat.TunnelHealth{
		Connections:      clampInt(s.Tunnel.Connections, MaxConnections),
		TransportVersion: heartbeat.Printable(s.Tunnel.TransportVersion, MaxShortString),
	}
	if s.Tunnel.Ready != nil {
		ready := *s.Tunnel.Ready
		t.Ready = &ready
	}
	h.Tunnel = t

	h.Routes = &heartbeat.RouteHealth{
		Count:      clampInt(s.Routes.Count, MaxRouteCount),
		Agent:      clampInt(s.Routes.CountByKind[status.RouteKindAgent], MaxRouteCount),
		FirstParty: clampInt(s.Routes.CountByKind[status.RouteKindFirstParty], MaxRouteCount),
		FailClosed: s.Routes.FailClosed,
	}

	b := &heartbeat.BridgeHealth{Enabled: s.Bridge.Enabled}
	if b.Enabled {
		if s.Bridge.LDAPReachable != nil {
			reachable := *s.Bridge.LDAPReachable
			b.LDAPReachable = &reachable
		}
		switch mode := strings.ToLower(s.Bridge.LDAPTLSMode); mode {
		case "ldaps", "starttls":
			b.TLSMode = mode
		}
		b.OpenCursors = clampInt(s.Bridge.OpenCursors, MaxOpenCursors)
		denied := s.Bridge.Requests.Denied
		if denied > MaxDeniedRequests {
			denied = MaxDeniedRequests
		}
		b.DeniedRequests = int64(denied)
	}
	h.Bridge = b

	if skew := s.ControlPlane.ClockSkewSeconds; skew != nil {
		v := clamp(*skew, -MaxSkewSeconds, MaxSkewSeconds)
		h.ClockSkewSeconds = &v
	}
	return h
}

// overall drops heartbeat_failing, route_proxy_not_forwarding (not in the
// control plane's schema yet; see Build) and any code outside the contract's
// pattern, caps the list at MaxReasons, and makes the state "ok" when no
// reason is left.
func overall(o status.Overall) (string, []string) {
	var reasons []string
	for _, r := range o.Reasons {
		if r == status.ReasonHeartbeatFailing || r == status.ReasonRouteProxyNotForwarding || !reasonPattern.MatchString(r) {
			continue
		}
		if len(reasons) == MaxReasons {
			break
		}
		reasons = append(reasons, r)
	}
	switch {
	case len(reasons) == 0:
		return status.OverallOK, nil
	case o.State == status.OverallDown:
		return status.OverallDown, reasons
	default:
		return status.OverallDegraded, reasons
	}
}
