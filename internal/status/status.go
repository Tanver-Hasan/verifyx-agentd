// Package status is the running agent's single source of truth about its own
// health. Components report into a Registry; the Registry produces one
// Snapshot for the status CLI, the status listener, the support bundle, the
// local admin console and the heartbeat's health report. It also keeps a bounded
// ring of recent structured log events (see EventRing and Registry.LogHandler).
//
// The package imports only the standard library. Components do not import
// it: each declares the small reporter interface it needs (for example
// heartbeat.Reporter, supervisor.Reporter, bridge.Reporter) with primitive
// arguments, and *Registry satisfies all of them. cmd/verifyx-agentd is the
// only place that wires them together.
//
// # Snapshot (JSON, stable snake_case names)
//
//	generated_at                      time the snapshot was taken (RFC 3339, UTC)
//	overall.state                     "ok" | "degraded" | "down"
//	overall.reasons                   reason codes, [] when ok (see below)
//	agent.version                     agent version
//	agent.os, agent.arch              runtime.GOOS / runtime.GOARCH
//	agent.pid                         process id
//	agent.started_at                  process start (registry creation)
//	agent.uptime_seconds              whole seconds since started_at
//	agent.connector_id                enrolled connector id
//	agent.control_plane_host          host[:port] of the control plane URL only
//	agent.state_path                  path of the state file (path only)
//	agent.stuck_loops                 names of loops that have not ticked within LivenessFactor x their
//	                                  interval ("supervisor", "heartbeat", "route_sync"); [] when alive
//	control_plane.last_heartbeat_attempt_at   null until the first attempt
//	control_plane.last_heartbeat_success_at   null until the first success
//	control_plane.last_http_status    last HTTP status, 0 when no response
//	control_plane.consecutive_failures
//	control_plane.last_error_kind     short code ("timeout", "connect_failed", "http_status", ...), "" after a success
//	control_plane.health_report       what the control plane did with the last health report:
//	                                  "stored" | "rejected" | "absent" | "unknown" (older control plane, or none yet)
//	control_plane.agent_version       the control plane's judgement of this agent's version from the last
//	                                  recorded heartbeat: {"state": "current" | "update_available" |
//	                                  "unsupported" | "unknown", "minimum", "latest"} (versions "" when not
//	                                  given). Advisory: it never changes overall.
//	control_plane.clock_skew_seconds  local clock minus the control plane's, from the last successful
//	                                  heartbeat's Date header (round-trip midpoint); null until measured
//	control_plane.last_round_trip_ms  round-trip time of the last heartbeat that got an HTTP response; null before
//	control_plane.round_trips         [{"at", "ms"}] the last RoundTripHistory (20) of those, oldest first
//	routes.count                     routes currently allowed
//	routes.count_by_kind              {"agent": n, "first_party": n}
//	routes.last_sync_attempt_at, routes.last_sync_success_at
//	routes.last_sync_error_kind       short code, "" after a success
//	routes.fail_closed                true when the list was emptied to deny all
//	routes.fail_closed_reason         "load_failed" | "unauthorized" | "forbidden" | "not_found" | "invalid_response" | ""
//	route_proxy.enabled               true when run has --route-proxy-listen (off by default)
//	route_proxy.listen                its loopback address; "" when off
//	route_proxy.max_age_seconds       how long a list the control plane has not confirmed stays in force
//	route_proxy.enforcing             true while the proxy is serving: every request through it is checked
//	                                  against the allow-list (false when off or stopped)
//	route_proxy.allowing              true when the list in force lets listed routes through; false when every
//	                                  request is refused
//	route_proxy.refusing_reason       "no_list" | "stale" | "fail_closed" when not allowing, else ""
//	route_proxy.list_confirmed_at     when the control plane last confirmed the list (a successful sync, or the
//	                                  persisted file's time after a restart); null when never
//	route_proxy.requests.forwarded, route_proxy.requests.refused, route_proxy.requests.upstream_failed
//	route_proxy.requests.refused_by_reason  {"<routeproxy reason code>": n} (bounded; extra codes count as "other")
//	tunnel.state                      "starting" | "running" | "backing_off" | "stopped"
//	tunnel.restart_count              connector transport restarts since the agent started
//	tunnel.last_exit_reason           "exit_code_<n>" | "exited_cleanly" | "killed" | "start_failed" | ""
//	tunnel.transport_version          connector transport version, e.g. "2026.11.1", "" if unknown
//	tunnel.metrics_address            loopback address of the transport's metrics listener
//	tunnel.ready                      true | false | null (unknown) from the transport's /ready
//	tunnel.connections                edge connections reported by /ready
//	tunnel.last_metrics_read_at       last successful /ready read
//	tunnel.last_metrics_error_kind    "unreachable" | "malformed" | "unexpected_status" | ... | ""
//	tunnel.backoff_seconds            wait before the next transport start while backing_off; 0 otherwise
//	tunnel.next_start_at              when that wait ends; null unless backing_off
//	bridge.enabled, bridge.listen, bridge.ldap_tls_mode, bridge.ldap_server_name
//	bridge.ldap_reachable             true | false | null (no health check yet)
//	bridge.ldap_checked_at
//	bridge.ldap_error_kind            why the last health check failed: "bind_failed" (the directory answered
//	                                  but refused the service account) | "unavailable" | "other" | "" (ok or none)
//	bridge.directory_kind             "active_directory" | "ldap" | "" (rootDSE not read yet)
//	bridge.naming_contexts            naming contexts the directory publishes (count only)
//	bridge.directory_info_read_at     when the rootDSE was last read
//	bridge.open_cursors               open paged searches
//	bridge.secret_attributes_dropped  never-returned (secret-bearing) names the config listed in
//	                                  ldap.allowed_attributes and the bridge dropped (count only;
//	                                  "config show" and doctor name them)
//	bridge.jwks.last_fetch_at, bridge.jwks.last_fetch_ok (null before the first fetch),
//	bridge.jwks.last_success_at, bridge.jwks.key_count
//	bridge.jwks.key_ids               ids of the issuer's usable request-signing keys (public; at most
//	                                  MaxKeyIDs (16), each at most 128 printable bytes, sorted)
//	bridge.requests.authorized, bridge.requests.denied,
//	bridge.requests.denied_by_reason  {"<reqauth reason code>": n}
//	bridge.authentications.total      completed credential checks since the agent started
//	bridge.authentications.by_result  {"<result code>": n} (bounded; extra codes count as "other")
//	bridge.authentications.last_check_at, bridge.authentications.last_success_at (result "ok")
//	bridge.authentications.latency_ms {"samples", "p50", "p95", "max"}: nearest-rank percentiles over the
//	                                  last LatencyWindow (128) check durations; all 0 before the first
//	bridge.authentications.recent_ms  the last RecentLatencies (40) durations in ms, oldest first
//	bridge.authentications.in_flight  credential checks running now
//	bridge.authentications.throttled_users  users the failure throttle is pausing now (a count; never who)
//	bridge.hpke_key.kid, bridge.hpke_key.created_at   the current password-encryption key ("" / null when none)
//	bridge.hpke_key.previous_kid, bridge.hpke_key.previous_not_after   the rotated-out key during its grace period
//	bridge.response_key.kid, bridge.response_key.created_at   the current response-signing key ("" / null when none)
//	bridge.response_key.previous_kid, bridge.response_key.previous_not_after   the rotated-out key, still published
//	                                  (signing only until the control plane confirms the new key) during its grace period
//	bridge.response_key.signing_kid   the key that signs responses now: the newest key the control plane
//	                                  confirmed, else the current key ("" when none)
//	bridge.lockout.policy             directory lockout policy the bridge read: "domain" | "unreadable" |
//	                                  "not_active_directory" | "unknown" (not read yet)
//	bridge.lockout.directory_threshold            the domain's lockoutThreshold (0: never locks); null when unknown
//	bridge.lockout.directory_lockout_duration_seconds   the domain's lockoutDuration (0: until unlocked); null when unknown
//	bridge.lockout.configured_max_failures        auth.max_failures
//	bridge.lockout.effective_max_failures         the budget in force for users without a fine-grained policy
//	                                              (min(max_failures, threshold - 2), at least 1)
//	bridge.lockout.effective_cooldown_seconds     the cool-down in force for those users
//	bridge.lockout.reduced            true when effective_max_failures < configured_max_failures
//	bridge.lockout.read_at            when the policy was last read (null before)
//
// The instrumentation is fixed-size (metrics.go): rings allocated once
// (credential-check latencies, heartbeat round trips), counters and gauges.
// It holds durations, times, counts and result codes, never a login, DN,
// address or other identity. None of it is sent to the control plane:
// package healthreport maps only its contract's fields.
//
// # Overall rules (Evaluate)
//
// down, when the tunnel cannot carry traffic:
//
//	tunnel_stopped        tunnel.state is "stopped"
//	tunnel_not_running    tunnel.state is "starting" or "backing_off"
//	tunnel_not_ready      tunnel.state is "running" and tunnel.ready is false
//
// degraded, when the tunnel may work but something the operator relies on
// does not:
//
//	tunnel_readiness_unknown  tunnel.state is "running" and tunnel.ready is null
//	heartbeat_failing         control_plane.consecutive_failures >= HeartbeatFailureThreshold,
//	                          or no heartbeat has succeeded yet and the last one failed
//	routes_fail_closed        routes.fail_closed
//	route_proxy_not_forwarding  route_proxy.enabled and not (route_proxy.enforcing and
//	                          route_proxy.allowing): the proxy is not serving, or refuses every request
//	ldap_unreachable          bridge.enabled and bridge.ldap_reachable is false
//	jwks_unavailable          bridge.enabled and bridge.jwks.last_fetch_ok is false
//	clock_skew                |control_plane.clock_skew_seconds| > MaxClockSkewSeconds (the bridge's
//	                          token lifetime); absent until a skew has been measured
//
// ok otherwise. Any down reason makes the state down; reasons of both kinds
// are listed, down reasons first.
package status

import (
	"net/url"
	"os"
	"runtime"
	"sync"
	"time"
)

// Overall states.
const (
	OverallOK       = "ok"
	OverallDegraded = "degraded"
	OverallDown     = "down"
)

// Tunnel supervisor states.
const (
	TunnelStarting   = "starting"
	TunnelRunning    = "running"
	TunnelBackingOff = "backing_off"
	TunnelStopped    = "stopped"
)

// Route kinds counted in routes.count_by_kind.
const (
	RouteKindAgent      = "agent"
	RouteKindFirstParty = "first_party"
)

// Reason codes in overall.reasons.
const (
	ReasonTunnelStopped           = "tunnel_stopped"
	ReasonTunnelNotRunning        = "tunnel_not_running"
	ReasonTunnelNotReady          = "tunnel_not_ready"
	ReasonTunnelReadinessUnknown  = "tunnel_readiness_unknown"
	ReasonHeartbeatFailing        = "heartbeat_failing"
	ReasonRoutesFailClosed        = "routes_fail_closed"
	ReasonLDAPUnreachable         = "ldap_unreachable"
	ReasonJWKSUnavailable         = "jwks_unavailable"
	ReasonClockSkew               = "clock_skew"
	ReasonRouteProxyNotForwarding = "route_proxy_not_forwarding"
)

// HeartbeatFailureThreshold is how many consecutive failed heartbeats (one
// per 30 s interval) make the agent degraded.
const HeartbeatFailureThreshold = 2

// MaxClockSkewSeconds is the clock skew against the control plane above
// which the agent is degraded: the bridge's maximum token lifetime.
const MaxClockSkewSeconds = 120

// Health report results in control_plane.health_report.
const (
	HealthReportStored   = "stored"
	HealthReportRejected = "rejected"
	HealthReportAbsent   = "absent"
	HealthReportUnknown  = "unknown"
)

// maxDenyReasons bounds bridge.requests.denied_by_reason; further distinct
// reasons are counted under "other".
const maxDenyReasons = 32

// Snapshot is the agent's state at one moment. See the package comment for
// the meaning of every field.
type Snapshot struct {
	GeneratedAt  time.Time    `json:"generated_at"`
	Overall      Overall      `json:"overall"`
	Agent        Agent        `json:"agent"`
	ControlPlane ControlPlane `json:"control_plane"`
	Routes       Routes       `json:"routes"`
	Tunnel       Tunnel       `json:"tunnel"`
	Bridge       Bridge       `json:"bridge"`
	RouteProxy   RouteProxy   `json:"route_proxy"`
}

// Overall is the summary state and the reason codes behind it.
type Overall struct {
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
}

// Agent describes this process.
type Agent struct {
	Version          string    `json:"version"`
	OS               string    `json:"os"`
	Arch             string    `json:"arch"`
	PID              int       `json:"pid"`
	StartedAt        time.Time `json:"started_at"`
	UptimeSeconds    int64     `json:"uptime_seconds"`
	ConnectorID      string    `json:"connector_id"`
	ControlPlaneHost string    `json:"control_plane_host"`
	StatePath        string    `json:"state_path"`
	StuckLoops       []string  `json:"stuck_loops"`
}

// ControlPlane is the heartbeat's view of the control plane.
type ControlPlane struct {
	LastAttemptAt       *time.Time   `json:"last_heartbeat_attempt_at"`
	LastSuccessAt       *time.Time   `json:"last_heartbeat_success_at"`
	LastHTTPStatus      int          `json:"last_http_status"`
	ConsecutiveFailures int          `json:"consecutive_failures"`
	LastErrorKind       string       `json:"last_error_kind"`
	HealthReport        string       `json:"health_report"`
	AgentVersion        AgentVersion `json:"agent_version"`
	ClockSkewSeconds    *int64       `json:"clock_skew_seconds"`
	LastRoundTripMS     *int64       `json:"last_round_trip_ms"`
	RoundTrips          []RoundTrip  `json:"round_trips"`
}

// AgentVersion is the control plane's judgement of this agent's version.
type AgentVersion struct {
	State   string `json:"state"`
	Minimum string `json:"minimum"`
	Latest  string `json:"latest"`
}

// Agent version states in control_plane.agent_version.state.
const (
	AgentVersionCurrent         = "current"
	AgentVersionUpdateAvailable = "update_available"
	AgentVersionUnsupported     = "unsupported"
	AgentVersionUnknown         = "unknown"
)

// Routes is the route allow-list's state.
type Routes struct {
	Count             int            `json:"count"`
	CountByKind       map[string]int `json:"count_by_kind"`
	LastSyncAttemptAt *time.Time     `json:"last_sync_attempt_at"`
	LastSyncSuccessAt *time.Time     `json:"last_sync_success_at"`
	LastSyncErrorKind string         `json:"last_sync_error_kind"`
	FailClosed        bool           `json:"fail_closed"`
	FailClosedReason  string         `json:"fail_closed_reason"`
}

// Tunnel is the transport supervisor's and readiness poller's state.
type Tunnel struct {
	State                string     `json:"state"`
	RestartCount         int        `json:"restart_count"`
	LastExitReason       string     `json:"last_exit_reason"`
	TransportVersion     string     `json:"transport_version"`
	MetricsAddress       string     `json:"metrics_address"`
	Ready                *bool      `json:"ready"`
	Connections          int        `json:"connections"`
	LastMetricsReadAt    *time.Time `json:"last_metrics_read_at"`
	LastMetricsErrorKind string     `json:"last_metrics_error_kind"`
	BackoffSeconds       int        `json:"backoff_seconds"`
	NextStartAt          *time.Time `json:"next_start_at"`
}

// Bridge is the directory bridge's state.
type Bridge struct {
	Enabled         bool       `json:"enabled"`
	Listen          string     `json:"listen"`
	LDAPTLSMode     string     `json:"ldap_tls_mode"`
	LDAPServerName  string     `json:"ldap_server_name"`
	LDAPReachable   *bool      `json:"ldap_reachable"`
	LDAPCheckedAt   *time.Time `json:"ldap_checked_at"`
	LDAPErrorKind   string     `json:"ldap_error_kind"`
	DirectoryKind   string     `json:"directory_kind"`
	NamingContexts  int        `json:"naming_contexts"`
	DirectoryInfoAt *time.Time `json:"directory_info_read_at"`
	OpenCursors     int        `json:"open_cursors"`
	// SecretAttributesDropped counts the never-returned names dropped from
	// ldap.allowed_attributes when the config was loaded.
	SecretAttributesDropped int             `json:"secret_attributes_dropped"`
	JWKS                    JWKS            `json:"jwks"`
	Requests                Requests        `json:"requests"`
	Authentications         Authentications `json:"authentications"`
	HPKEKey                 HPKEKey         `json:"hpke_key"`
	ResponseKey             ResponseKey     `json:"response_key"`
	Lockout                 Lockout         `json:"lockout"`
}

// Lockout is the directory lockout policy the bridge read and the failure
// budget it applies (see the package comment).
type Lockout struct {
	Policy                   string     `json:"policy"`
	DirectoryThreshold       *int       `json:"directory_threshold"`
	DirectoryDurationSeconds *int       `json:"directory_lockout_duration_seconds"`
	ConfiguredMaxFailures    int        `json:"configured_max_failures"`
	EffectiveMaxFailures     int        `json:"effective_max_failures"`
	EffectiveCooldownSeconds int        `json:"effective_cooldown_seconds"`
	Reduced                  bool       `json:"reduced"`
	ReadAt                   *time.Time `json:"read_at"`
}

// Authentications counts completed credential checks by result code.
type Authentications struct {
	Total          uint64            `json:"total"`
	ByResult       map[string]uint64 `json:"by_result"`
	LastCheckAt    *time.Time        `json:"last_check_at"`
	LastSuccessAt  *time.Time        `json:"last_success_at"`
	Latency        Latency           `json:"latency_ms"`
	RecentMS       []int64           `json:"recent_ms"`
	InFlight       int               `json:"in_flight"`
	ThrottledUsers int               `json:"throttled_users"`
}

// HPKEKey describes the bridge's password-encryption key (public facts only).
type HPKEKey struct {
	KID              string     `json:"kid"`
	CreatedAt        *time.Time `json:"created_at"`
	PreviousKID      string     `json:"previous_kid"`
	PreviousNotAfter *time.Time `json:"previous_not_after"`
}

// ResponseKey describes the bridge's response-signing key (public facts
// only).
type ResponseKey struct {
	KID              string     `json:"kid"`
	CreatedAt        *time.Time `json:"created_at"`
	PreviousKID      string     `json:"previous_kid"`
	PreviousNotAfter *time.Time `json:"previous_not_after"`
	SigningKID       string     `json:"signing_kid"`
}

// JWKS is the bridge's issuer key cache state.
type JWKS struct {
	LastFetchAt   *time.Time `json:"last_fetch_at"`
	LastFetchOK   *bool      `json:"last_fetch_ok"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	KeyCount      int        `json:"key_count"`
	KeyIDs        []string   `json:"key_ids"`
}

// Requests counts bridge authorisation decisions since the agent started.
type Requests struct {
	Authorized     uint64            `json:"authorized"`
	Denied         uint64            `json:"denied"`
	DeniedByReason map[string]uint64 `json:"denied_by_reason"`
}

// RouteState is what the route allow-list reports after a load or sync.
type RouteState struct {
	Count            int
	CountByKind      map[string]int
	FailClosed       bool
	FailClosedReason string
}

// RouteProxy is the local route proxy's state (see the package comment).
type RouteProxy struct {
	Enabled         bool               `json:"enabled"`
	Listen          string             `json:"listen"`
	MaxAgeSeconds   int64              `json:"max_age_seconds"`
	Enforcing       bool               `json:"enforcing"`
	Allowing        bool               `json:"allowing"`
	RefusingReason  string             `json:"refusing_reason"`
	ListConfirmedAt *time.Time         `json:"list_confirmed_at"`
	Requests        RouteProxyRequests `json:"requests"`
}

// RouteProxyRequests counts the route proxy's decisions since the agent
// started.
type RouteProxyRequests struct {
	Forwarded       uint64            `json:"forwarded"`
	Refused         uint64            `json:"refused"`
	UpstreamFailed  uint64            `json:"upstream_failed"`
	RefusedByReason map[string]uint64 `json:"refused_by_reason"`
}

// RouteProxyInfo is the route proxy's static configuration.
type RouteProxyInfo struct {
	Listen string
	MaxAge time.Duration
}

// RouteProxyList is the route proxy's view of the allow-list in force.
type RouteProxyList struct {
	// Allowing is false when every request is refused.
	Allowing bool
	// RefusingReason is "no_list", "stale" or "fail_closed" when not
	// Allowing.
	RefusingReason string
	// ConfirmedAt is when the control plane last confirmed the list; nil
	// when it never has.
	ConfirmedAt *time.Time
}

// BridgeInfo is the bridge's static configuration shown in the snapshot.
type BridgeInfo struct {
	Listen         string
	LDAPTLSMode    string
	LDAPServerName string
	// SecretAttributesDropped is len(bridge.Config.DroppedSecretAttributes()).
	SecretAttributesDropped int
}

// Config configures a Registry.
type Config struct {
	Version     string
	ConnectorID string
	// ControlPlane is the control plane base URL; only its host is kept.
	ControlPlane string
	StatePath    string
	// EventCapacity bounds the event ring (default DefaultEventCapacity).
	EventCapacity int
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Registry collects component reports. All methods are safe for concurrent
// use. The zero value is not usable; call New.
type Registry struct {
	now    func() time.Time
	events *EventRing
	debug  lineRing

	mu         sync.Mutex
	agent      Agent
	cp         ControlPlane
	cpEverOK   bool
	routes     Routes
	tunnel     Tunnel
	bridge     Bridge
	routeProxy RouteProxy
	// routeProxyList, when not nil, is called (without the lock held) on
	// every snapshot for the route proxy's view of the allow-list.
	routeProxyList func() RouteProxyList
	cursorGauge    func() int
	loops          map[string]*loopState

	inFlightGauge  func() int
	throttledGauge func() int
	latencies      msRing
	roundTrips     []RoundTrip
	rtNext         int
	rtCount        int
}

// New returns a Registry for this process. The tunnel starts in "starting".
func New(cfg Config) *Registry {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	capacity := cfg.EventCapacity
	if capacity <= 0 {
		capacity = DefaultEventCapacity
	}
	return &Registry{
		now:    now,
		events: NewEventRing(capacity),
		agent: Agent{
			Version:          cfg.Version,
			OS:               runtime.GOOS,
			Arch:             runtime.GOARCH,
			PID:              os.Getpid(),
			StartedAt:        now().UTC(),
			ConnectorID:      cfg.ConnectorID,
			ControlPlaneHost: hostOnly(cfg.ControlPlane),
			StatePath:        cfg.StatePath,
		},
		cp:         ControlPlane{HealthReport: HealthReportUnknown, AgentVersion: AgentVersion{State: AgentVersionUnknown}},
		routes:     Routes{CountByKind: emptyKinds()},
		routeProxy: RouteProxy{Requests: RouteProxyRequests{RefusedByReason: map[string]uint64{}}},
		tunnel:     Tunnel{State: TunnelStarting},
		bridge: Bridge{Requests: Requests{DeniedByReason: map[string]uint64{}}, Authentications: Authentications{ByResult: map[string]uint64{}},
			Lockout: Lockout{Policy: "unknown"}},
		loops:      map[string]*loopState{},
		latencies:  newMSRing(LatencyWindow),
		roundTrips: make([]RoundTrip, RoundTripHistory),
	}
}

// hostOnly keeps host[:port] of a URL and drops scheme, credentials, path
// and query.
func hostOnly(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func emptyKinds() map[string]int {
	return map[string]int{RouteKindAgent: 0, RouteKindFirstParty: 0}
}

func (r *Registry) stamp() *time.Time {
	t := r.now().UTC()
	return &t
}

func boolPtr(b bool) *bool { return &b }

// HealthReportResult records what the control plane did with the last
// health report ("stored", "rejected", "absent"); anything else is
// "unknown". It implements heartbeat.Reporter.
func (r *Registry) HealthReportResult(result string) {
	switch result {
	case HealthReportStored, HealthReportRejected, HealthReportAbsent:
	default:
		result = HealthReportUnknown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cp.HealthReport = result
}

// AgentVersionStatus records the control plane's judgement of this agent's
// version; an unexpected state is "unknown" and drops the versions. It
// implements heartbeat.Reporter.
func (r *Registry) AgentVersionStatus(state, minimum, latest string) {
	switch state {
	case AgentVersionCurrent, AgentVersionUpdateAvailable, AgentVersionUnsupported:
	default:
		state, minimum, latest = AgentVersionUnknown, "", ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cp.AgentVersion = AgentVersion{State: state, Minimum: minimum, Latest: latest}
}

// ClockSkew records the measured skew (local minus control plane), rounded
// to whole seconds. It implements heartbeat.Reporter.
func (r *Registry) ClockSkew(d time.Duration) {
	sec := int64(d.Round(time.Second) / time.Second)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cp.ClockSkewSeconds = &sec
}

// HeartbeatResult records one heartbeat: errKind is "" for a success (HTTP
// 200), otherwise a short code; httpStatus is 0 when there was no response.
// It implements heartbeat.Reporter.
func (r *Registry) HeartbeatResult(httpStatus int, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.stamp()
	r.cp.LastAttemptAt = at
	r.cp.LastHTTPStatus = httpStatus
	if errKind == "" {
		r.cp.LastSuccessAt = at
		r.cp.ConsecutiveFailures = 0
		r.cp.LastErrorKind = ""
		r.cpEverOK = true
		return
	}
	r.cp.ConsecutiveFailures++
	r.cp.LastErrorKind = errKind
}

// RouteSync records one route sync attempt: errKind is "" for a success.
func (r *Registry) RouteSync(errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.stamp()
	r.routes.LastSyncAttemptAt = at
	r.routes.LastSyncErrorKind = errKind
	if errKind == "" {
		r.routes.LastSyncSuccessAt = at
	}
}

// RouteStateChanged records the allow-list's current contents.
func (r *Registry) RouteStateChanged(s RouteState) {
	kinds := emptyKinds()
	for k, n := range s.CountByKind {
		kinds[k] = n
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routes.Count = s.Count
	r.routes.CountByKind = kinds
	r.routes.FailClosed = s.FailClosed
	r.routes.FailClosedReason = ""
	if s.FailClosed {
		r.routes.FailClosedReason = s.FailClosedReason
	}
}

// TunnelState records a supervisor transition. exitReason is set with
// "backing_off"; metricsAddr with "starting". A "starting" that follows
// "backing_off" counts as a restart, and every "starting" resets readiness
// to unknown. It implements supervisor.Reporter.
func (r *Registry) TunnelState(state, exitReason, metricsAddr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if state == TunnelStarting {
		if r.tunnel.State == TunnelBackingOff {
			r.tunnel.RestartCount++
		}
		r.tunnel.Ready = nil
		r.tunnel.Connections = 0
		r.tunnel.BackoffSeconds = 0
		r.tunnel.NextStartAt = nil
		if metricsAddr != "" {
			r.tunnel.MetricsAddress = metricsAddr
		}
	}
	if exitReason != "" {
		r.tunnel.LastExitReason = exitReason
	}
	r.tunnel.State = state
}

// TunnelReadiness records one read of the transport's /ready endpoint. ready
// is nil when it could not be determined; errKind is "" on a clean read.
func (r *Registry) TunnelReadiness(ready *bool, connections int, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ready == nil {
		r.tunnel.Ready = nil
	} else {
		r.tunnel.Ready = boolPtr(*ready)
	}
	r.tunnel.Connections = connections
	r.tunnel.LastMetricsErrorKind = errKind
	if errKind == "" {
		r.tunnel.LastMetricsReadAt = r.stamp()
	}
}

// SetTransportVersion records the connector transport's x.y.z version.
func (r *Registry) SetTransportVersion(v string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tunnel.TransportVersion = v
}

// EnableBridge marks the directory bridge as configured. openCursors, when
// not nil, is called (without the registry lock held) on every snapshot.
func (r *Registry) EnableBridge(info BridgeInfo, openCursors func() int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bridge.Enabled = true
	r.bridge.Listen = info.Listen
	r.bridge.LDAPTLSMode = info.LDAPTLSMode
	r.bridge.LDAPServerName = info.LDAPServerName
	r.bridge.SecretAttributesDropped = max(0, info.SecretAttributesDropped)
	r.cursorGauge = openCursors
}

// BridgeAuth records one bridge authorisation decision. reason is the
// reqauth reason code for a denial. It implements bridge.Reporter.
func (r *Registry) BridgeAuth(allowed bool, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if allowed {
		r.bridge.Requests.Authorized++
		return
	}
	r.bridge.Requests.Denied++
	if reason == "" {
		reason = "unknown"
	}
	byReason := r.bridge.Requests.DeniedByReason
	if _, known := byReason[reason]; !known && len(byReason) >= maxDenyReasons {
		reason = "other"
	}
	byReason[reason]++
}

// maxAuthResults bounds bridge.authentications.by_result.
const maxAuthResults = 16

// BridgeAuthentication counts one completed credential check and records how
// long it took (in the fixed LatencyWindow ring). It implements
// bridge.Reporter.
func (r *Registry) BridgeAuthentication(result string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.latencies.add(durationMS(d))
	at := r.stamp()
	r.bridge.Authentications.LastCheckAt = at
	if result == "ok" {
		r.bridge.Authentications.LastSuccessAt = at
	}
	r.bridge.Authentications.Total++
	by := r.bridge.Authentications.ByResult
	if result == "" {
		result = "unknown"
	}
	if _, known := by[result]; !known && len(by) >= maxAuthResults {
		result = "other"
	}
	by[result]++
}

// BridgeHPKEKey records the bridge's current password-encryption key and,
// during its grace period, the previous one (previousKID "" when none).
func (r *Registry) BridgeHPKEKey(kid string, createdAt time.Time, previousKID string, previousNotAfter *time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := createdAt.UTC()
	r.bridge.HPKEKey = HPKEKey{KID: kid, CreatedAt: &c, PreviousKID: previousKID, PreviousNotAfter: copyTime(previousNotAfter)}
}

// BridgeResponseKey records the bridge's current response-signing key and,
// during its grace period, the previous one (previousKID "" when none).
func (r *Registry) BridgeResponseKey(kid string, createdAt time.Time, previousKID string, previousNotAfter *time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := createdAt.UTC()
	r.bridge.ResponseKey = ResponseKey{KID: kid, CreatedAt: &c, PreviousKID: previousKID, PreviousNotAfter: copyTime(previousNotAfter),
		SigningKID: r.bridge.ResponseKey.SigningKID}
}

// BridgeResponseSigningKey records which response-signing key signs now.
func (r *Registry) BridgeResponseSigningKey(kid string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bridge.ResponseKey.SigningKID = kid
}

// BridgeLDAPHealth records the result of a directory health check: errKind
// is "" when reachable, otherwise a short code ("bind_failed" when the
// directory answered but refused the service account, "unavailable", ...).
// It implements bridge.Reporter.
func (r *Registry) BridgeLDAPHealth(reachable bool, errKind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bridge.LDAPReachable = boolPtr(reachable)
	r.bridge.LDAPCheckedAt = r.stamp()
	r.bridge.LDAPErrorKind = ""
	if !reachable {
		r.bridge.LDAPErrorKind = code(errKind)
		if r.bridge.LDAPErrorKind == "" {
			r.bridge.LDAPErrorKind = "other"
		}
	}
}

// BridgeJWKSFetch records one fetch of the issuer's JWKS and, on success,
// the key ids of the usable keys (public identifiers; at most MaxKeyIDs are
// kept). It implements bridge.Reporter.
func (r *Registry) BridgeJWKSFetch(ok bool, kids []string) {
	ids := keyIDs(kids)
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.stamp()
	r.bridge.JWKS.LastFetchAt = at
	r.bridge.JWKS.LastFetchOK = boolPtr(ok)
	if ok {
		r.bridge.JWKS.LastSuccessAt = at
		r.bridge.JWKS.KeyCount = len(kids)
		r.bridge.JWKS.KeyIDs = ids
	}
}

// Events returns the event ring's contents, oldest first.
func (r *Registry) Events() []Event { return r.events.Events() }

// Ring returns the registry's event ring.
func (r *Registry) Ring() *EventRing { return r.events }

// Snapshot returns a deep copy of the current state with overall computed.
func (r *Registry) Snapshot() Snapshot {
	r.mu.Lock()
	now := r.now().UTC()
	s := Snapshot{
		GeneratedAt:  now,
		Agent:        r.agent,
		ControlPlane: copyControlPlane(r.cp),
		Routes:       copyRoutes(r.routes),
		Tunnel:       copyTunnel(r.tunnel),
		Bridge:       copyBridge(r.bridge),
	}
	s.Agent.StuckLoops = r.stuckLocked(now)
	s.ControlPlane.RoundTrips = r.roundTripsLocked()
	lat := r.latencies.values()
	everOK := r.cpEverOK
	gauge, inFlight, throttled := r.cursorGauge, r.inFlightGauge, r.throttledGauge
	proxyList := r.routeProxyList
	s.RouteProxy = copyRouteProxy(r.routeProxy)
	r.mu.Unlock()

	s.Bridge.Authentications.Latency = Percentiles(lat)
	s.Bridge.Authentications.RecentMS = lat[max(0, len(lat)-RecentLatencies):]
	if gauge != nil {
		s.Bridge.OpenCursors = gauge()
	}
	if inFlight != nil {
		s.Bridge.Authentications.InFlight = inFlight()
	}
	if throttled != nil {
		s.Bridge.Authentications.ThrottledUsers = throttled()
	}
	if proxyList != nil {
		l := proxyList()
		s.RouteProxy.Allowing = l.Allowing
		s.RouteProxy.RefusingReason = ""
		if !l.Allowing {
			s.RouteProxy.RefusingReason = l.RefusingReason
		}
		s.RouteProxy.ListConfirmedAt = copyTime(l.ConfirmedAt)
	}
	s.Agent.UptimeSeconds = int64(now.Sub(s.Agent.StartedAt) / time.Second)
	s.Overall = evaluate(&s, everOK)
	return s
}

// Evaluate computes the overall state of s by the rules in the package
// comment. A snapshot from Registry.Snapshot already carries it; Evaluate
// lets a reader (for example the CLI) recompute it from a decoded snapshot.
// Without the registry's history it treats "no success yet" as
// last_heartbeat_success_at being null.
func Evaluate(s Snapshot) Overall {
	return evaluate(&s, s.ControlPlane.LastSuccessAt != nil)
}

func evaluate(s *Snapshot, heartbeatEverOK bool) Overall {
	var down, degraded []string
	switch s.Tunnel.State {
	case TunnelStopped:
		down = append(down, ReasonTunnelStopped)
	case TunnelRunning:
		switch {
		case s.Tunnel.Ready == nil:
			degraded = append(degraded, ReasonTunnelReadinessUnknown)
		case !*s.Tunnel.Ready:
			down = append(down, ReasonTunnelNotReady)
		}
	default: // starting, backing_off, or unknown
		down = append(down, ReasonTunnelNotRunning)
	}
	cp := s.ControlPlane
	if cp.ConsecutiveFailures >= HeartbeatFailureThreshold || (!heartbeatEverOK && cp.ConsecutiveFailures > 0) {
		degraded = append(degraded, ReasonHeartbeatFailing)
	}
	if skew := cp.ClockSkewSeconds; skew != nil && (*skew > MaxClockSkewSeconds || *skew < -MaxClockSkewSeconds) {
		degraded = append(degraded, ReasonClockSkew)
	}
	if s.Routes.FailClosed {
		degraded = append(degraded, ReasonRoutesFailClosed)
	}
	if rp := s.RouteProxy; rp.Enabled && (!rp.Enforcing || !rp.Allowing) {
		degraded = append(degraded, ReasonRouteProxyNotForwarding)
	}
	if s.Bridge.Enabled {
		if s.Bridge.LDAPReachable != nil && !*s.Bridge.LDAPReachable {
			degraded = append(degraded, ReasonLDAPUnreachable)
		}
		if s.Bridge.JWKS.LastFetchOK != nil && !*s.Bridge.JWKS.LastFetchOK {
			degraded = append(degraded, ReasonJWKSUnavailable)
		}
	}
	reasons := append(append([]string{}, down...), degraded...)
	switch {
	case len(down) > 0:
		return Overall{State: OverallDown, Reasons: reasons}
	case len(degraded) > 0:
		return Overall{State: OverallDegraded, Reasons: reasons}
	default:
		return Overall{State: OverallOK, Reasons: reasons}
	}
}

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func copyBool(b *bool) *bool {
	if b == nil {
		return nil
	}
	return boolPtr(*b)
}

func copyControlPlane(c ControlPlane) ControlPlane {
	if c.ClockSkewSeconds != nil {
		v := *c.ClockSkewSeconds
		c.ClockSkewSeconds = &v
	}
	if c.LastRoundTripMS != nil {
		v := *c.LastRoundTripMS
		c.LastRoundTripMS = &v
	}
	c.LastAttemptAt = copyTime(c.LastAttemptAt)
	c.LastSuccessAt = copyTime(c.LastSuccessAt)
	return c
}

func copyRoutes(r Routes) Routes {
	kinds := make(map[string]int, len(r.CountByKind))
	for k, v := range r.CountByKind {
		kinds[k] = v
	}
	r.CountByKind = kinds
	r.LastSyncAttemptAt = copyTime(r.LastSyncAttemptAt)
	r.LastSyncSuccessAt = copyTime(r.LastSyncSuccessAt)
	return r
}

func copyTunnel(t Tunnel) Tunnel {
	t.Ready = copyBool(t.Ready)
	t.LastMetricsReadAt = copyTime(t.LastMetricsReadAt)
	t.NextStartAt = copyTime(t.NextStartAt)
	return t
}

func copyBridge(b Bridge) Bridge {
	b.LDAPReachable = copyBool(b.LDAPReachable)
	b.LDAPCheckedAt = copyTime(b.LDAPCheckedAt)
	b.JWKS.LastFetchAt = copyTime(b.JWKS.LastFetchAt)
	b.JWKS.LastFetchOK = copyBool(b.JWKS.LastFetchOK)
	b.JWKS.LastSuccessAt = copyTime(b.JWKS.LastSuccessAt)
	b.JWKS.KeyIDs = append([]string{}, b.JWKS.KeyIDs...)
	b.DirectoryInfoAt = copyTime(b.DirectoryInfoAt)
	b.Authentications.LastCheckAt = copyTime(b.Authentications.LastCheckAt)
	b.Authentications.LastSuccessAt = copyTime(b.Authentications.LastSuccessAt)
	reasons := make(map[string]uint64, len(b.Requests.DeniedByReason))
	for k, v := range b.Requests.DeniedByReason {
		reasons[k] = v
	}
	b.Requests.DeniedByReason = reasons
	by := make(map[string]uint64, len(b.Authentications.ByResult))
	for k, v := range b.Authentications.ByResult {
		by[k] = v
	}
	b.Authentications.ByResult = by
	b.HPKEKey.CreatedAt = copyTime(b.HPKEKey.CreatedAt)
	b.HPKEKey.PreviousNotAfter = copyTime(b.HPKEKey.PreviousNotAfter)
	b.ResponseKey.CreatedAt = copyTime(b.ResponseKey.CreatedAt)
	b.ResponseKey.PreviousNotAfter = copyTime(b.ResponseKey.PreviousNotAfter)
	b.Lockout.DirectoryThreshold = copyInt(b.Lockout.DirectoryThreshold)
	b.Lockout.DirectoryDurationSeconds = copyInt(b.Lockout.DirectoryDurationSeconds)
	b.Lockout.ReadAt = copyTime(b.Lockout.ReadAt)
	return b
}

func copyInt(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// BridgeLockoutPolicy records the directory lockout policy the bridge read
// and the failure budget in force. threshold and durationSeconds are -1
// when unknown. It implements bridge.Reporter.
func (r *Registry) BridgeLockoutPolicy(policy string, threshold, durationSeconds, configuredMax, effectiveMax, cooldownSeconds int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Lockout{Policy: policy, ConfiguredMaxFailures: configuredMax, EffectiveMaxFailures: effectiveMax,
		EffectiveCooldownSeconds: cooldownSeconds, Reduced: effectiveMax < configuredMax, ReadAt: r.stamp()}
	if threshold >= 0 {
		l.DirectoryThreshold = &threshold
	}
	if durationSeconds >= 0 {
		l.DirectoryDurationSeconds = &durationSeconds
	}
	r.bridge.Lockout = l
}

// maxProxyReasons bounds route_proxy.requests.refused_by_reason.
const maxProxyReasons = 32

// EnableRouteProxy marks the route proxy as configured. list, when not nil,
// is called (without the registry lock held) on every snapshot.
func (r *Registry) EnableRouteProxy(info RouteProxyInfo, list func() RouteProxyList) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routeProxy.Enabled = true
	r.routeProxy.Listen = info.Listen
	r.routeProxy.MaxAgeSeconds = int64(info.MaxAge / time.Second)
	r.routeProxyList = list
}

// RouteProxyServing records that the route proxy started or stopped
// serving. It implements routeproxy.Reporter.
func (r *Registry) RouteProxyServing(serving bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routeProxy.Enforcing = serving && r.routeProxy.Enabled
}

// RouteProxyRequest counts one route proxy decision: outcome is
// "forwarded", "refused" or "upstream_failed"; reason is the refusal reason.
// It implements routeproxy.Reporter.
func (r *Registry) RouteProxyRequest(outcome, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := &r.routeProxy.Requests
	switch outcome {
	case "forwarded":
		q.Forwarded++
	case "upstream_failed":
		q.UpstreamFailed++
	case "refused":
		q.Refused++
		reason = code(reason)
		if reason == "" {
			reason = "unknown"
		}
		if _, known := q.RefusedByReason[reason]; !known && len(q.RefusedByReason) >= maxProxyReasons {
			reason = "other"
		}
		q.RefusedByReason[reason]++
	}
}

func copyRouteProxy(p RouteProxy) RouteProxy {
	p.ListConfirmedAt = copyTime(p.ListConfirmedAt)
	by := make(map[string]uint64, len(p.Requests.RefusedByReason))
	for k, v := range p.Requests.RefusedByReason {
		by[k] = v
	}
	p.Requests.RefusedByReason = by
	return p
}
