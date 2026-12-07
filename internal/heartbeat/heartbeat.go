// Package heartbeat posts liveness and the agent's health report to the
// control plane on an interval.
//
// Wire contract (POST {controlPlane}/connectors/{id}/heartbeat, bearer agent
// token; every field optional, unknown keys ignored by the control plane):
//
//	{"version": "<= 64 chars", "health": Health, "bridge_keys": [BridgeKey, ...],
//	 "bridge_response_keys": [BridgeResponseKey, ...]}
//
// bridge_keys (at most two entries, omitted when the bridge has no key) is
// the directory bridge's HPKE public key for password encryption, and
// during its grace period the rotated-out key:
//
//	{"kid": "<base64url SHA-256 of the raw public key>", "kem": 32, "kdf": 1, "aead": 3,
//	 "public_key": "<base64url raw X25519 key>", "created_at": <unix seconds>,
//	 "not_after": <unix seconds> | null}
//
// It travels here, on the agent's own HTTPS channel to the control plane,
// and never through the tunnel: the tunnel path is what the encryption
// protects against, so a key fetched over it could be substituted. A
// control plane that does not know the member ignores it.
//
// bridge_response_keys (at most two entries, omitted when the bridge has no
// key) is the directory bridge's ES256 (P-256) public key that signs its
// responses (header VerifyX-Bridge-Signature; contract in package bridge),
// and during its grace period the rotated-out key (which signs only until
// the control plane confirms the new key; see the response below):
//
//	{"kid": "<RFC 7638 JWK thumbprint, SHA-256, base64url>", "alg": "ES256", "crv": "P-256",
//	 "x": "<base64url 32-byte X>", "y": "<base64url 32-byte Y>", "created_at": <unix seconds>,
//	 "not_after": <unix seconds> | null}
//
// It travels on the same channel as bridge_keys for the same reason: a key
// fetched over the tunnel could be substituted by whoever forges the
// responses. A control plane that does not know the member ignores it.
//
// health.tunnel carries {"ready", "connections", "cloudflared_version"}.
// The last is the connector transport's x.y.z version under the name the
// control plane's schema uses today; it goes from agent to service only and
// is never shown to the customer. Renaming it needs the control plane to
// accept the new name first.
//
// The response is 200 {"ok": true, "health": "stored" | "rejected" | "absent",
// "version_status": {"state", "minimum", "latest"},
// "bridge_response_keys": "stored" | "unchanged" | "rejected" | "absent" | "cleared"}
// (400 only for an invalid version). bridge_response_keys says what happened
// to the response-signing keys this heartbeat sent: "stored" (saved) and
// "unchanged" (already held) confirm them, and the bridge then signs with the
// newest confirmed key (package respkey); any other value, or none from an
// older control plane ("unknown"), confirms nothing. A "health" of
// "rejected" means the heartbeat counted and only the health report was
// dropped. version_status judges the version this heartbeat sent against
// the range the control plane supports: state "current" | "update_available"
// | "unsupported" | "unknown", minimum and latest a version or null. It is
// advisory (the control plane refuses nothing on version); a missing or
// unexpected value is "unknown". An older control plane answers 200
// with an empty or different body; that is reported as "unknown", not as an
// error. The health report is advisory: the control plane must never grant
// access based on it.
package heartbeat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
)

// Payload is the heartbeat body.
type Payload struct {
	Version    string      `json:"version,omitempty"`
	Health     *Health     `json:"health,omitempty"`
	BridgeKeys []BridgeKey `json:"bridge_keys,omitempty"`
	// BridgeResponseKeys are the bridge's response-signing public keys.
	BridgeResponseKeys []BridgeResponseKey `json:"bridge_response_keys,omitempty"`
}

// MaxBridgeKeys bounds Payload.BridgeKeys.
const MaxBridgeKeys = 2

// BridgeKey is one published bridge HPKE public key.
type BridgeKey struct {
	KID       string `json:"kid"`
	KEM       uint16 `json:"kem"`
	KDF       uint16 `json:"kdf"`
	AEAD      uint16 `json:"aead"`
	PublicKey string `json:"public_key"`
	CreatedAt int64  `json:"created_at"`
	NotAfter  *int64 `json:"not_after"`
}

// MaxBridgeResponseKeys bounds Payload.BridgeResponseKeys.
const MaxBridgeResponseKeys = 2

// BridgeResponseKey is one published bridge response-signing public key
// (ES256; kid is the RFC 7638 thumbprint).
type BridgeResponseKey struct {
	KID       string `json:"kid"`
	Alg       string `json:"alg"`
	Crv       string `json:"crv"`
	X         string `json:"x"`
	Y         string `json:"y"`
	CreatedAt int64  `json:"created_at"`
	NotAfter  *int64 `json:"not_after"`
}

// Health is the contract's health object. Build it with package
// healthreport, which clamps every value into the contract's bounds.
type Health struct {
	Overall          string        `json:"overall,omitempty"`
	Reasons          []string      `json:"reasons,omitempty"`
	UptimeSeconds    *int64        `json:"uptime_seconds,omitempty"`
	OS               string        `json:"os,omitempty"`
	Arch             string        `json:"arch,omitempty"`
	Tunnel           *TunnelHealth `json:"tunnel,omitempty"`
	Routes           *RouteHealth  `json:"routes,omitempty"`
	Bridge           *BridgeHealth `json:"bridge,omitempty"`
	ClockSkewSeconds *int64        `json:"clock_skew_seconds,omitempty"`
}

// TunnelHealth is health.tunnel. Ready is omitted when unknown.
type TunnelHealth struct {
	Ready       *bool `json:"ready,omitempty"`
	Connections int   `json:"connections"`
	// TransportVersion is the connector transport's x.y.z version. Its wire
	// name is the control plane's current schema name and must not change
	// until the control plane accepts a new one (see the package comment).
	TransportVersion string `json:"cloudflared_version,omitempty"`
}

// RouteHealth is health.routes.
type RouteHealth struct {
	Count      int  `json:"count"`
	Agent      int  `json:"agent"`
	FirstParty int  `json:"first_party"`
	FailClosed bool `json:"fail_closed"`
}

// BridgeHealth is health.bridge. When Enabled is false only
// {"enabled": false} is sent.
type BridgeHealth struct {
	Enabled        bool
	LDAPReachable  *bool  // null when not checked yet
	TLSMode        string // "ldaps", "starttls", or "" for null
	OpenCursors    int
	DeniedRequests int64
}

// MarshalJSON sends {"enabled": false} for a bridge that is off, and every
// field (with explicit nulls) for one that is on.
func (b BridgeHealth) MarshalJSON() ([]byte, error) {
	if !b.Enabled {
		return []byte(`{"enabled":false}`), nil
	}
	var tls *string
	if b.TLSMode == "ldaps" || b.TLSMode == "starttls" {
		tls = &b.TLSMode
	}
	return json.Marshal(struct {
		Enabled        bool    `json:"enabled"`
		LDAPReachable  *bool   `json:"ldap_reachable"`
		TLSMode        *string `json:"tls_mode"`
		OpenCursors    int     `json:"open_cursors"`
		DeniedRequests int64   `json:"denied_requests"`
	}{true, b.LDAPReachable, tls, b.OpenCursors, b.DeniedRequests})
}

// Health report results from the control plane's response.
const (
	ResultStored   = "stored"
	ResultRejected = "rejected"
	ResultAbsent   = "absent"
	ResultUnknown  = "unknown"
)

// Results of the response's bridge_response_keys member. Stored and
// Unchanged mean the control plane holds exactly the keys this heartbeat
// sent (KeysAccepted).
const (
	KeysResultStored    = "stored"
	KeysResultUnchanged = "unchanged"
	KeysResultRejected  = "rejected"
	KeysResultAbsent    = "absent"
	KeysResultCleared   = "cleared"
	KeysResultUnknown   = "unknown"
)

// KeysAccepted reports whether a bridge_response_keys result confirms the
// keys the heartbeat sent.
func KeysAccepted(result string) bool {
	return result == KeysResultStored || result == KeysResultUnchanged
}

// Version states from the response's version_status.
const (
	VersionCurrent         = "current"
	VersionUpdateAvailable = "update_available"
	VersionUnsupported     = "unsupported"
	VersionUnknown         = "unknown"
)

// VersionStatus is the response's version_status, sanitised: State is one of
// the Version* constants, Minimum and Latest printable ASCII of at most 64
// characters, "" when absent.
type VersionStatus struct {
	State   string
	Minimum string
	Latest  string
}

// rejectedWarnEvery rate-limits the agentd_health_rejected warning.
const rejectedWarnEvery = 10 * time.Minute

// maxResponseBytes caps the response body read.
const maxResponseBytes = 64 << 10

// Sender posts heartbeats until ctx is cancelled. Errors are logged and retried
// on the next tick — a missed heartbeat marks the connector degraded, never fatal.
type Sender struct {
	controlPlane string
	connectorID  string
	agentToken   string
	version      string
	interval     time.Duration
	client       *http.Client
	reporter     Reporter
	onTick       func()
	now          func() time.Time

	onResponseKeys func(kids []string, result string)

	lastRejectedWarn time.Time
	lastVersionState string
}

// Reporter receives the outcome of every heartbeat.
type Reporter interface {
	// HeartbeatResult: errKind is "" when the control plane recorded the
	// heartbeat (HTTP 200), otherwise a short code ("timeout",
	// "connect_failed", "http_status", ...); httpStatus is 0 without a
	// response.
	HeartbeatResult(httpStatus int, errKind string)
	// HealthReportResult is "stored", "rejected", "absent" or "unknown",
	// after every recorded heartbeat.
	HealthReportResult(result string)
	// ClockSkew is local time minus the control plane's, measured from a
	// recorded heartbeat's Date header.
	ClockSkew(d time.Duration)
	// HeartbeatRoundTrip is the time from sending a heartbeat to its HTTP
	// response (any status), reported before HeartbeatResult. A heartbeat
	// without a response reports none.
	HeartbeatRoundTrip(d time.Duration)
	// AgentVersionStatus is the control plane's judgement of this agent's
	// version (state one of the Version* constants; minimum and latest ""
	// when absent), after every recorded heartbeat.
	AgentVersionStatus(state, minimum, latest string)
}

func New(controlPlane, connectorID, agentToken, version string, interval time.Duration) *Sender {
	return &Sender{
		controlPlane: controlPlane,
		connectorID:  connectorID,
		agentToken:   agentToken,
		version:      SanitizeVersion(version),
		interval:     interval,
		client:       egress.Client(15 * time.Second),
		now:          time.Now,
	}
}

// SetTick sets a function Run calls on every iteration of its loop
// (liveness). Call it before Run.
func (s *Sender) SetTick(f func()) { s.onTick = f }

// SetResponseKeysHook sets a function called after every recorded heartbeat
// (HTTP 200) that carried bridge_response_keys, with the kids it sent and
// the response's bridge_response_keys result (one of the KeysResult*
// constants; anything else is KeysResultUnknown). Call it before Run.
func (s *Sender) SetResponseKeysHook(f func(kids []string, result string)) { s.onResponseKeys = f }

// SetReporter sets the outcome reporter. Call it before Run.
func (s *Sender) SetReporter(r Reporter) { s.reporter = r }

// SanitizeVersion makes version fit the contract (printable ASCII, at most
// 64 characters); an empty result is "dev".
func SanitizeVersion(v string) string {
	v = Printable(v, 64)
	if v == "" {
		return "dev"
	}
	return v
}

// Printable keeps at most max bytes of printable ASCII (0x20-0x7E),
// replacing every other byte or rune with '?'.
func Printable(s string, max int) string {
	out := make([]byte, 0, min(len(s), max))
	for _, r := range s {
		if len(out) == max {
			break
		}
		if r >= 0x20 && r <= 0x7e {
			out = append(out, byte(r))
		} else {
			out = append(out, '?')
		}
	}
	return string(out)
}

// Run sends one heartbeat immediately, then on every interval tick. observe
// is called before each send for the current health; the sender fills
// Version. The control plane stores only the latest health report and
// records an event only when it changes, so the full report goes on every
// heartbeat.
func (s *Sender) Run(ctx context.Context, observe func() Payload) {
	tick := func() {
		if s.onTick != nil {
			s.onTick()
		}
		s.send(ctx, observe())
	}
	tick()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

// send posts one heartbeat and reports the outcome.
func (s *Sender) send(ctx context.Context, payload Payload) {
	payload.Version = s.version
	if len(payload.BridgeKeys) > MaxBridgeKeys {
		payload.BridgeKeys = payload.BridgeKeys[:MaxBridgeKeys]
	}
	if len(payload.BridgeResponseKeys) > MaxBridgeResponseKeys {
		payload.BridgeResponseKeys = payload.BridgeResponseKeys[:MaxBridgeResponseKeys]
	}
	status, errKind, result, version, respKeys, skew, rtt := s.post(ctx, payload)
	if errKind == "" && s.onResponseKeys != nil && len(payload.BridgeResponseKeys) > 0 && ctx.Err() == nil {
		kids := make([]string, 0, len(payload.BridgeResponseKeys))
		for _, k := range payload.BridgeResponseKeys {
			kids = append(kids, k.KID)
		}
		s.onResponseKeys(kids, respKeys)
	}
	if s.reporter == nil || ctx.Err() != nil {
		return
	}
	if status != 0 {
		s.reporter.HeartbeatRoundTrip(rtt)
	}
	s.reporter.HeartbeatResult(status, errKind)
	if errKind != "" {
		return
	}
	s.reporter.HealthReportResult(result)
	s.reporter.AgentVersionStatus(version.State, version.Minimum, version.Latest)
	if skew != nil {
		s.reporter.ClockSkew(*skew)
	}
}

func (s *Sender) post(ctx context.Context, payload Payload) (status int, errKind, result string, version VersionStatus, respKeys string, skew *time.Duration, rtt time.Duration) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("heartbeat marshal failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		return 0, "internal", "", VersionStatus{State: VersionUnknown}, KeysResultUnknown, nil, 0
	}
	url := fmt.Sprintf("%s/connectors/%s/heartbeat", trimSlash(s.controlPlane), s.connectorID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		slog.Error("heartbeat request failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		return 0, "internal", "", VersionStatus{State: VersionUnknown}, KeysResultUnknown, nil, 0
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.agentToken)
	sent := s.now()
	res, err := s.client.Do(req)
	received := s.now()
	if err != nil {
		kind := egress.ErrorKind(err)
		if ctx.Err() == nil {
			slog.Warn("heartbeat failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error_kind", kind, "error", err.Error())
		}
		return 0, kind, "", VersionStatus{State: VersionUnknown}, KeysResultUnknown, nil, 0
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if res.StatusCode != http.StatusOK {
		slog.Warn("heartbeat rejected", "event", "agentd_heartbeat_rejected", "connector_id", s.connectorID, "status", res.StatusCode)
		return res.StatusCode, "http_status", "", VersionStatus{State: VersionUnknown}, KeysResultUnknown, nil, received.Sub(sent)
	}
	result, version, respKeys = parseResponse(raw)
	s.logVersionChange(version)
	if result == ResultRejected && (s.lastRejectedWarn.IsZero() || received.Sub(s.lastRejectedWarn) >= rejectedWarnEvery) {
		s.lastRejectedWarn = received
		slog.Warn("control plane rejected the health report", "event", "agentd_health_rejected", "connector_id", s.connectorID)
	}
	if d, ok := MeasureSkew(sent, received, res.Header.Get("Date")); ok {
		skew = &d
	}
	return res.StatusCode, "", result, version, respKeys, skew, received.Sub(sent)
}

// logVersionChange logs the control plane's version judgement once each time
// it changes, not on every heartbeat.
func (s *Sender) logVersionChange(v VersionStatus) {
	if v.State == s.lastVersionState {
		return
	}
	s.lastVersionState = v.State
	switch v.State {
	case VersionUnsupported:
		slog.Warn("this agent version is no longer supported; upgrade verifyx-agentd", "event", "agentd_version_unsupported",
			"connector_id", s.connectorID, "version", s.version, "minimum_version", v.Minimum)
	case VersionUpdateAvailable:
		slog.Info("a newer verifyx-agentd is available", "event", "agentd_update_available",
			"connector_id", s.connectorID, "version", s.version, "latest_version", v.Latest)
	}
}

// parseResponse reads {"health": "...", "version_status": {...},
// "bridge_response_keys": "..."} defensively: an oversized, empty,
// non-JSON or differently shaped body (an older control plane) gives
// "unknown" for each.
func parseResponse(raw []byte) (string, VersionStatus, string) {
	unknown := VersionStatus{State: VersionUnknown}
	if len(raw) == 0 || len(raw) > maxResponseBytes {
		return ResultUnknown, unknown, KeysResultUnknown
	}
	var doc struct {
		Health             any `json:"health"`
		VersionStatus      any `json:"version_status"`
		BridgeResponseKeys any `json:"bridge_response_keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ResultUnknown, unknown, KeysResultUnknown
	}
	keys := KeysResultUnknown
	switch v, _ := doc.BridgeResponseKeys.(string); v {
	case KeysResultStored, KeysResultUnchanged, KeysResultRejected, KeysResultAbsent, KeysResultCleared:
		keys = v
	}
	result := ResultUnknown
	switch v, _ := doc.Health.(string); v {
	case ResultStored, ResultRejected, ResultAbsent:
		result = v
	}
	return result, parseVersionStatus(doc.VersionStatus), keys
}

func parseVersionStatus(v any) VersionStatus {
	obj, ok := v.(map[string]any)
	if !ok {
		return VersionStatus{State: VersionUnknown}
	}
	state, _ := obj["state"].(string)
	switch state {
	case VersionCurrent, VersionUpdateAvailable, VersionUnsupported:
	default:
		return VersionStatus{State: VersionUnknown}
	}
	minimum, _ := obj["minimum"].(string)
	latest, _ := obj["latest"].(string)
	return VersionStatus{State: state, Minimum: Printable(minimum, 64), Latest: Printable(latest, 64)}
}

// MeasureSkew estimates local clock minus server clock from an HTTP Date
// header. The server stamped the response somewhere between sent and
// received, so the midpoint is the local time to compare; Date has whole-
// second resolution (truncated), so the server's time is taken as Date +
// 0.5 s. A missing or unparsable header gives no measurement.
func MeasureSkew(sent, received time.Time, date string) (time.Duration, bool) {
	if date == "" || received.Before(sent) {
		return 0, false
	}
	server, err := http.ParseTime(date)
	if err != nil {
		return 0, false
	}
	mid := sent.Add(received.Sub(sent) / 2)
	return mid.Sub(server.Add(500 * time.Millisecond)), true
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
