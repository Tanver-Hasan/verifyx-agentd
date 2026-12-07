package console

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

type heartbeatHealth = heartbeat.Health

func keyFile(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), credkey.FileName)
}

func has(reasons []string, codes ...string) bool {
	for _, r := range reasons {
		for _, c := range codes {
			if r == c {
				return true
			}
		}
	}
	return false
}

// ---- overview ----------------------------------------------------------------

type reasonView struct {
	Code    string
	Hop     string
	Summary string
	Action  string
}

type hopView struct{ Name, State, Word string }

type areaView struct {
	Href, Title, State, Word, Summary string
}

type overviewView struct {
	Snap    status.Snapshot
	Verdict *reasonView
	Others  []reasonView
	Class   string
	Hops    []hopView
	Tiles   []tile
	Facts   card
	Areas   []areaView
}

var refreshChoices = map[string]int{"": 0, "10": 10, "30": 30, "60": 60}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, sess *session) {
	refresh, ok := refreshChoices[r.URL.Query().Get("refresh")]
	if !ok {
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown refresh interval", "Use 10, 30 or 60 seconds, or turn refresh off.")
		return
	}
	snap := s.deps.Status.Snapshot()
	bridgeOn := s.deps.Directory != nil
	v := overviewView{Snap: snap, Class: map[string]string{status.OverallOK: "ok", status.OverallDegraded: "warn", status.OverallDown: "bad"}[snap.Overall.State]}
	for i, code := range snap.Overall.Reasons {
		e := status.ExplainIn(code, snap)
		rv := reasonView{Code: code, Hop: e.Hop, Summary: e.Summary, Action: e.Action}
		if i == 0 {
			v.Verdict = &rv
			continue
		}
		v.Others = append(v.Others, rv)
	}
	v.Hops = hops(snap, bridgeOn)

	a := snap.Bridge.Authentications
	signins, last := "–", "–"
	signNote, lastNote := "directory bridge off", "directory bridge off"
	if bridgeOn {
		signins, signNote = strconv.FormatUint(a.Total, 10), "credential checks since the agent started"
		last, lastNote = "none yet", ""
		if a.LastSuccessAt != nil {
			last, lastNote = humanAge(s.now().Sub(*a.LastSuccessAt))+" ago", at(*a.LastSuccessAt)
		}
	}
	ready := "readiness unknown"
	if snap.Tunnel.Ready != nil {
		ready = map[bool]string{true: "connected to the connector network", false: "not connected"}[*snap.Tunnel.Ready]
	}
	v.Tiles = []tile{
		{"Uptime", (time.Duration(snap.Agent.UptimeSeconds) * time.Second).String(), "since " + at(snap.Agent.StartedAt)},
		{"Connections", strconv.Itoa(snap.Tunnel.Connections), ready},
		{"Sign-ins since start", signins, signNote},
		{"Last successful sign-in", last, lastNote},
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	v.Facts = card{ID: "facts-h", Name: "This agent", Rows: []row{
		{"Version", snap.Agent.Version},
		{"Operating system", snap.Agent.OS + "/" + snap.Agent.Arch},
		{"Host name", host},
		{"Process id", strconv.Itoa(snap.Agent.PID)},
		{"Started", at(snap.Agent.StartedAt)},
		{"Connector", snap.Agent.ConnectorID},
		{"Control plane", snap.Agent.ControlPlaneHost},
		{"Route enforcement", routeEnforcement(snap.RouteProxy)},
	}}
	if len(snap.Agent.StuckLoops) > 0 {
		v.Facts.State, v.Facts.Word = "bad", "Loop stuck"
		v.Facts.Rows = append(v.Facts.Rows, row{"Stuck loops", orNone(snap.Agent.StuckLoops) + " (restart the agent)"})
	}
	v.Areas = areas(snap, bridgeOn)
	p := s.basePage(sess, "Overview", "overview")
	p.Refresh = refresh
	p.Body = v
	s.render(w, http.StatusOK, "overview", p)
}

// hops is the chain from VerifyX to the directory, each with a state.
func hops(s status.Snapshot, bridgeOn bool) []hopView {
	rs := s.Overall.Reasons
	word := map[string]string{"ok": "working", "bad": "failing", "warn": "attention", "off": "not checked yet"}
	h := func(name, state string) hopView { return hopView{name, state, word[state]} }
	cp := "ok"
	switch {
	case has(rs, status.ReasonHeartbeatFailing, status.ReasonRoutesFailClosed):
		cp = "bad"
	case s.ControlPlane.LastAttemptAt == nil:
		cp = "off"
	}
	net := "ok"
	switch {
	case has(rs, status.ReasonTunnelStopped, status.ReasonTunnelNotRunning, status.ReasonTunnelNotReady):
		net = "bad"
	case has(rs, status.ReasonTunnelReadinessUnknown):
		net = "warn"
	}
	out := []hopView{h(status.HopControlPlane, cp), h(status.HopNetwork, net)}
	if skew := s.ControlPlane.ClockSkewSeconds; skew != nil {
		out = append(out, h(status.HopClock, okOr(!has(rs, status.ReasonClockSkew))))
	}
	if !bridgeOn {
		return out
	}
	b := s.Bridge
	keys := "ok"
	switch {
	case b.JWKS.LastFetchOK == nil:
		keys = "off"
	case !*b.JWKS.LastFetchOK:
		keys = "bad"
	}
	dir, acct := "off", "off"
	if b.LDAPReachable != nil {
		switch {
		case *b.LDAPReachable:
			dir, acct = "ok", "ok"
		case b.LDAPErrorKind == "bind_failed":
			dir, acct = "ok", "bad"
		default:
			dir = "bad"
		}
	}
	return append(out, h(status.HopSigningKeys, keys), h(status.HopDirectory, dir), h(status.HopServiceAccount, acct))
}

func areas(s status.Snapshot, bridgeOn bool) []areaView {
	rs := s.Overall.Reasons
	conn := "ok"
	switch {
	case has(rs, status.ReasonTunnelStopped, status.ReasonTunnelNotRunning, status.ReasonTunnelNotReady):
		conn = "bad"
	case has(rs, status.ReasonTunnelReadinessUnknown, status.ReasonHeartbeatFailing, status.ReasonClockSkew):
		conn = "warn"
	}
	routes := okOr(!s.Routes.FailClosed && s.Routes.LastSyncErrorKind == "")
	switch {
	case s.Routes.FailClosed:
		routes = "bad"
	case s.Routes.LastSyncAttemptAt == nil:
		routes = "off"
	}
	out := []areaView{
		{"/connection", "Connection", conn, "", "Transport " + s.Tunnel.State + ", " + strconv.Itoa(s.Tunnel.Connections) + " connection(s), " +
			strconv.Itoa(s.ControlPlane.ConsecutiveFailures) + " failed heartbeat(s) in a row."},
		{"/routes", "Synced from VerifyX", routes, "", strconv.Itoa(s.Routes.Count) + " route(s); last sync " + when(s.Routes.LastSyncSuccessAt) + "."},
	}
	if bridgeOn {
		b := s.Bridge
		dir := "off"
		if b.LDAPReachable != nil {
			dir = okOr(*b.LDAPReachable)
			if !*b.LDAPReachable {
				dir = "bad"
			}
		}
		keys := "off"
		if b.JWKS.LastFetchOK != nil {
			keys = okOr(*b.JWKS.LastFetchOK)
		}
		out = append(out,
			areaView{"/directory", "Directory", dir, "", "Server " + b.LDAPServerName + " (" + b.LDAPTLSMode + "); " + yesNo(b.LDAPReachable, "not checked yet") + " on the last check."},
			areaView{"/activity", "Sign-in activity", "", "", strconv.FormatUint(b.Authentications.Total, 10) + " credential check(s), " +
				strconv.FormatUint(b.Requests.Denied, 10) + " request(s) denied since start."},
			areaView{"/keys", "Keys", keys, "", "Password key " + orDash(b.HPKEKey.KID) + "; " + strconv.Itoa(b.JWKS.KeyCount) + " signing key(s) from VerifyX."},
		)
	}
	out = append(out, areaView{"/checks", "Diagnostics", "", "", "Run the same checks as \"verifyx-agentd doctor\"."})
	word := map[string]string{"ok": "Working", "warn": "Attention", "bad": "Failing", "off": "Not checked yet"}
	for i := range out {
		out[i].Word = word[out[i].State]
	}
	return out
}

// ---- connection ----------------------------------------------------------------

type historyRow struct{ Time, What string }

type proxyRow struct{ Destination, Used, Path string }

type connectionView struct {
	Transport  card
	Heartbeat  card
	Spark      *sparkline
	RoundTrips []status.RoundTrip
	History    []historyRow
	Proxies    []proxyRow
}

var transportEvents = map[string]string{
	"agentd_transport_connected":    "Connected to the connector network",
	"agentd_transport_disconnected": "Disconnected from the connector network",
	"agentd_tunnel_exited":          "Connector transport exited; restarting",
}

const historyRows = 20

var exitWords = map[string]string{
	"exited_cleanly": "exited cleanly",
	"killed":         "stopped by a signal",
	"start_failed":   "could not be started",
}

func (s *Server) handleConnectionPage(w http.ResponseWriter, _ *http.Request, sess *session) {
	snap := s.deps.Status.Snapshot()
	t, cp := snap.Tunnel, snap.ControlPlane
	v := connectionView{}

	tState := okOr(t.State == status.TunnelRunning && t.Ready != nil && *t.Ready)
	if has(snap.Overall.Reasons, status.ReasonTunnelStopped, status.ReasonTunnelNotRunning, status.ReasonTunnelNotReady) {
		tState = "bad"
	}
	exit := "none"
	if t.LastExitReason != "" {
		exit = exitWords[t.LastExitReason]
		if exit == "" {
			exit = t.LastExitReason
		}
	}
	backoff := "none (not backing off)"
	if t.State == status.TunnelBackingOff && t.NextStartAt != nil {
		backoff = (time.Duration(t.BackoffSeconds) * time.Second).String() + ", next start at " + when(t.NextStartAt)
	}
	readErr := "none"
	if t.LastMetricsErrorKind != "" {
		readErr = t.LastMetricsErrorKind
	}
	v.Transport = badge(card{ID: "transport-h", Name: "Connector transport", State: tState, Rows: []row{
		{"State", t.State},
		{"Connected to the connector network", yesNo(t.Ready, "unknown")},
		{"Connections up", strconv.Itoa(t.Connections)},
		{"Restarts since the agent started", strconv.Itoa(t.RestartCount)},
		{"Last exit", exit},
		{"Current backoff", backoff},
		{"Readiness last read", when(t.LastMetricsReadAt)},
		{"Last readiness read error", readErr},
		{"Transport version", orDash(t.TransportVersion)},
	}})

	hbState := okOr(cp.LastAttemptAt != nil && cp.ConsecutiveFailures == 0)
	if has(snap.Overall.Reasons, status.ReasonHeartbeatFailing) {
		hbState = "bad"
	}
	if cp.LastAttemptAt == nil {
		hbState = "off"
	}
	rtt := "not measured yet"
	if cp.LastRoundTripMS != nil {
		rtt = (time.Duration(*cp.LastRoundTripMS) * time.Millisecond).String()
	}
	httpStatus := "no response yet"
	if cp.LastHTTPStatus != 0 {
		httpStatus = strconv.Itoa(cp.LastHTTPStatus)
	} else if cp.LastAttemptAt != nil {
		httpStatus = "none (no response to the last heartbeat)"
	}
	v.Heartbeat = badge(card{ID: "heartbeat-h", Name: "Heartbeat to the VerifyX control plane", State: hbState, Rows: []row{
		{"Control plane", snap.Agent.ControlPlaneHost},
		{"Route enforcement", routeEnforcement(snap.RouteProxy)},
		{"Last heartbeat sent", when(cp.LastAttemptAt)},
		{"Last heartbeat accepted", when(cp.LastSuccessAt)},
		{"Round-trip time of the last heartbeat", rtt},
		{"Failures in a row", strconv.Itoa(cp.ConsecutiveFailures)},
		{"Last HTTP status", httpStatus},
		{"Last error", orDash(cp.LastErrorKind)},
		{"Clock skew", skewWords(cp.ClockSkewSeconds)},
		{"Health report", healthReportWords[cp.HealthReport]},
	}})

	ms := make([]int64, 0, len(cp.RoundTrips))
	for _, rt := range cp.RoundTrips {
		ms = append(ms, rt.MS)
	}
	if len(ms) > 0 {
		l := status.Percentiles(ms)
		v.Spark = newSparkline("Heartbeat round-trip time, last "+strconv.Itoa(len(ms))+" heartbeats: median "+
			strconv.FormatInt(l.P50, 10)+" ms, highest "+strconv.FormatInt(l.Max, 10)+" ms", ms)
	}
	for i := len(cp.RoundTrips) - 1; i >= 0; i-- {
		v.RoundTrips = append(v.RoundTrips, cp.RoundTrips[i])
	}

	events := s.deps.Status.Events()
	for i := len(events) - 1; i >= 0 && len(v.History) < historyRows; i-- {
		if what, ok := transportEvents[events[i].Event]; ok {
			v.History = append(v.History, historyRow{at(events[i].Time), what})
		}
	}

	v.Proxies = append(v.Proxies, proxyRow{"VerifyX control plane (heartbeat, routes)", proxyWords(s.deps.Settings.ControlPlaneURL), "HTTPS"})
	if s.deps.Directory != nil {
		v.Proxies = append(v.Proxies, proxyRow{"VerifyX signing keys (tenant issuer)", proxyWords(s.deps.Directory.Effective().Issuer), "HTTPS"})
	}
	v.Proxies = append(v.Proxies, proxyRow{"Connector network", "the connector transport's own connections; see Diagnostics for the outbound checks", "TCP and UDP 7844"})

	p := s.basePage(sess, "Connection", "connection")
	p.Body = v
	s.render(w, http.StatusOK, "connection", p)
}

// proxyWords says which proxy the agent's HTTPS clients use for target,
// without credentials (egress.ProxyFor never returns them).
func proxyWords(target string) string {
	if target == "" {
		return "unknown"
	}
	p, err := egress.ProxyFor(target)
	switch {
	case err != nil:
		return "the proxy setting is not valid (HTTPS_PROXY / HTTP_PROXY / NO_PROXY)"
	case p == "":
		return "direct (no proxy applies)"
	default:
		return "via proxy " + p
	}
}

// ---- sign-in activity ------------------------------------------------------------

type countRow struct {
	Code, Meaning, Count string
}

type activityView struct {
	Tiles      []tile
	Results    []countRow
	ResultBars *barChart
	Latency    status.Latency
	Spark      *sparkline
	Requests   card
	Denials    []countRow
	DenyBars   *barChart
	Total      uint64
}

var resultMeanings = map[string]string{
	bridge.ResultOK:                 "Signed in: the password was right",
	bridge.ResultInvalidCredentials: "Wrong password",
	bridge.ResultNotFound:           "No user with that sign-in name",
	bridge.ResultAmbiguous:          "More than one user matched; no bind was tried",
	bridge.ResultAccountDisabled:    "Account disabled",
	bridge.ResultAccountLocked:      "Account locked by the directory",
	bridge.ResultPasswordExpired:    "Password expired",
	bridge.ResultMustChangePassword: "Password must be changed first",
	bridge.ResultAccountExpired:     "Account expired",
	bridge.ResultLogonNotPermitted:  "Sign-in not permitted (hours, workstation or account restriction)",
	bridge.ResultDirectoryDown:      "The directory could not be reached",
	bridge.ResultThrottled:          "Paused by the failure limit; the directory was not contacted",
	"other":                         "Other result codes",
}

var resultClass = map[string]string{
	bridge.ResultOK: "ok", bridge.ResultDirectoryDown: "bad", bridge.ResultThrottled: "warn", bridge.ResultAccountLocked: "warn",
}

func (s *Server) handleActivityPage(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off",
			"Sign-in activity needs the directory bridge. Start the agent with --bridge-config to enable it.")
		return
	}
	b := s.deps.Status.Snapshot().Bridge
	a := b.Authentications
	v := activityView{Latency: a.Latency, Total: a.Total}
	last := "none yet"
	if a.LastSuccessAt != nil {
		last = humanAge(s.now().Sub(*a.LastSuccessAt)) + " ago"
	}
	v.Tiles = []tile{
		{"Credential checks", strconv.FormatUint(a.Total, 10), "since the agent started"},
		{"Last successful check", last, when(a.LastSuccessAt)},
		{"Checks in progress", strconv.Itoa(a.InFlight), "now"},
		{"Users paused", strconv.Itoa(a.ThrottledUsers), "by the failure limit, now"},
	}
	codes := make([]string, 0, len(a.ByResult))
	for c := range a.ByResult {
		codes = append(codes, c)
	}
	sort.Slice(codes, func(i, j int) bool {
		if a.ByResult[codes[i]] != a.ByResult[codes[j]] {
			return a.ByResult[codes[i]] > a.ByResult[codes[j]]
		}
		return codes[i] < codes[j]
	})
	var bars []barInput
	for _, c := range codes {
		meaning := resultMeanings[c]
		if meaning == "" {
			meaning = "Result code reported by the bridge"
		}
		v.Results = append(v.Results, countRow{c, meaning, strconv.FormatUint(a.ByResult[c], 10)})
		bars = append(bars, barInput{c, a.ByResult[c], resultClass[c]})
	}
	v.ResultBars = newBarChart("Credential checks by result since the agent started", bars)
	if a.Latency.Samples > 0 {
		v.Spark = newSparkline("Duration of the last "+strconv.Itoa(len(a.RecentMS))+" credential checks: median "+
			strconv.FormatInt(a.Latency.P50, 10)+" ms, 95th percentile "+strconv.FormatInt(a.Latency.P95, 10)+" ms", a.RecentMS)
	}
	v.Requests = card{ID: "requests-h", Name: "Requests from VerifyX", Rows: []row{
		{"Allowed", strconv.FormatUint(b.Requests.Authorized, 10)},
		{"Denied", strconv.FormatUint(b.Requests.Denied, 10)},
	}}
	reasons := make([]string, 0, len(b.Requests.DeniedByReason))
	for r := range b.Requests.DeniedByReason {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	var deny []barInput
	for _, r := range reasons {
		v.Denials = append(v.Denials, countRow{Code: r, Count: strconv.FormatUint(b.Requests.DeniedByReason[r], 10)})
		deny = append(deny, barInput{r, b.Requests.DeniedByReason[r], "bad"})
	}
	v.DenyBars = newBarChart("Denied requests by reason since the agent started", deny)
	p := s.basePage(sess, "Sign-in activity", "activity")
	p.Body = v
	s.render(w, http.StatusOK, "activity", p)
}

// ---- keys --------------------------------------------------------------------------

type keysView struct {
	Password card
	Response card
	Signing  card
	KeyIDs   []string
	KeyFile  string
}

func (s *Server) handleKeysPage(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off",
			"The keys belong to the directory bridge. Start the agent with --bridge-config to enable it.")
		return
	}
	b := s.deps.Status.Snapshot().Bridge
	vs := s.deps.Directory.VerifySettings()
	k := b.HPKEKey
	v := keysView{KeyIDs: b.JWKS.KeyIDs, KeyFile: keyFile(s.deps.Settings.StatePath)}
	pw := card{ID: "hpke-h", Name: "Password-encryption key", Note: "VerifyX encrypts each password to this key before it leaves the VerifyX service; only this agent can open it. The public key reaches VerifyX in the heartbeat, never through the tunnel."}
	if k.KID == "" {
		pw.State, pw.Word = "off", "None yet"
		pw.Rows = []row{{"Key id", "none yet (created when the bridge starts)"}}
	} else {
		pw.State, pw.Word = "ok", "In use"
		created, age := when(k.CreatedAt), "unknown"
		if k.CreatedAt != nil {
			age = humanAge(s.now().Sub(*k.CreatedAt))
		}
		pw.Rows = []row{{"Key id (kid)", k.KID}, {"Created", created}, {"Age", age}}
		if k.PreviousKID != "" {
			pw.Rows = append(pw.Rows, row{"Previous key id", k.PreviousKID}, row{"Previous key accepted until", when(k.PreviousNotAfter)})
		} else {
			pw.Rows = append(pw.Rows, row{"Previous key", "none in its grace period"})
		}
	}
	pw.Rows = append(pw.Rows, row{"Grace period after a rotation", vs.PreviousKeyGrace.String() + " (hpke.previous_key_grace)"})
	v.Password = pw

	rk := b.ResponseKey
	rc := card{ID: "resp-h", Name: "Response-signing key", Note: "The bridge signs every answer to an authenticated request with this key, so VerifyX can tell this agent's answers from forged or altered ones. The public key reaches VerifyX in the heartbeat, never through the tunnel."}
	if rk.KID == "" {
		rc.State, rc.Word = "off", "None yet"
		rc.Rows = []row{{"Key id", "none yet (created when the bridge starts)"}}
	} else {
		rc.State, rc.Word = "ok", "Signing"
		created, age := when(rk.CreatedAt), "unknown"
		if rk.CreatedAt != nil {
			age = humanAge(s.now().Sub(*rk.CreatedAt))
		}
		rc.Rows = []row{{"Key id (kid)", rk.KID}, {"Algorithm", "ES256 (P-256)"}, {"Created", created}, {"Age", age}}
		switch {
		case rk.SigningKID == "" || rk.SigningKID == rk.KID:
			rc.Rows = append(rc.Rows, row{"Signing with", "this key"})
		default:
			rc.Rows = append(rc.Rows, row{"Signing with", rk.SigningKID + " (the previous key, until VerifyX confirms this key in a heartbeat answer)"})
		}
		if rk.PreviousKID != "" {
			rc.Rows = append(rc.Rows, row{"Previous key id (published)", rk.PreviousKID}, row{"Previous key published until", when(rk.PreviousNotAfter)})
		} else {
			rc.Rows = append(rc.Rows, row{"Previous key", "none in its grace period"})
		}
	}
	v.Response = rc

	sign := card{ID: "jwks-h", Name: "Request-signing keys from VerifyX", Note: "Every request from VerifyX carries a token signed with one of these keys; the bridge refuses a request it cannot verify."}
	switch {
	case b.JWKS.LastFetchOK == nil:
		sign.State, sign.Word = "off", "Not fetched yet"
	case *b.JWKS.LastFetchOK:
		sign.State, sign.Word = "ok", "Fetched"
	default:
		sign.State, sign.Word = "bad", "Last fetch failed"
	}
	sign.Rows = []row{
		{"Issuer", s.deps.Directory.Effective().Issuer},
		{"Keys", strconv.Itoa(b.JWKS.KeyCount)},
		{"Last fetch", when(b.JWKS.LastFetchAt)},
		{"Last successful fetch", when(b.JWKS.LastSuccessAt)},
		{"Kept for", reqauth.DefaultJWKSCacheTTL.String() + ", then fetched again (and at once for an unknown key id, at most every 30 s)"},
	}
	v.Signing = sign
	p := s.basePage(sess, "Keys", "keys")
	p.Body = v
	s.render(w, http.StatusOK, "keys", p)
}

// routeEnforcement describes the route proxy in one line: whether forwarded
// requests are checked against the route allow-list, and whether the list
// in force lets anything through.
func routeEnforcement(p status.RouteProxy) string {
	counts := "; " + strconv.FormatUint(p.Requests.Forwarded, 10) + " forwarded, " +
		strconv.FormatUint(p.Requests.Refused, 10) + " refused since start"
	switch {
	case !p.Enabled:
		return "off: requests reach upstreams without a local allow-list check (run --route-proxy-listen)"
	case !p.Enforcing:
		return "configured on " + p.Listen + " but not serving: forwarded requests fail"
	case !p.Allowing:
		return "enforcing on " + p.Listen + ", refusing every request (" + orDash(p.RefusingReason) + ")" + counts
	}
	return "enforcing on " + p.Listen + "; list confirmed " + when(p.ListConfirmedAt) + counts
}
