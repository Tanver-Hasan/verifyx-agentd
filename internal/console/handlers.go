package console

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

func (s *Server) handleCSS(w http.ResponseWriter, r *http.Request, _ *session) {
	css, err := assets.ReadFile("static/" + strings.TrimPrefix(r.URL.Path, "/static/"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(css)
}

// ---- shared view pieces ------------------------------------------------------

// row is one key/value line of a card.
type row struct{ Key, Value string }

// card is a titled key/value table with an optional state badge.
type card struct {
	ID    string
	Name  string
	State string // "ok", "warn", "bad", "off" or "" (no badge)
	Word  string // the badge text
	Note  string
	Rows  []row
}

// tile is one stat tile. Tone colours it ("ok", "warn", "bad", "off", or ""
// for a neutral fact); the label and value always carry the meaning too.
type tile struct{ Label, Value, Note, Tone string }

// toneIf returns tone when n is above zero, else "" (a neutral tile).
func toneIf(n int, tone string) string {
	if n > 0 {
		return tone
	}
	return ""
}

func okOr(ok bool) string {
	if ok {
		return "ok"
	}
	return "warn"
}

var stateWords = map[string]string{"ok": "Working", "warn": "Attention", "bad": "Failing", "off": "Not checked yet"}

func badge(c card) card {
	if c.Word == "" {
		c.Word = stateWords[c.State]
	}
	return c
}

func orDash(v string) string {
	if v == "" {
		return "–"
	}
	return v
}

func yesNo(b *bool, unknown string) string {
	if b == nil {
		return unknown
	}
	if *b {
		return "yes"
	}
	return "no"
}

func skewWords(sec *int64) string {
	if sec == nil {
		return "not measured yet"
	}
	return fmt.Sprintf("%+d s (this host minus the control plane)", *sec)
}

var healthReportWords = map[string]string{
	status.HealthReportStored:   "stored by the control plane",
	status.HealthReportRejected: "rejected by the control plane (the heartbeat still counted)",
	status.HealthReportAbsent:   "not received by the control plane",
	status.HealthReportUnknown:  "unknown (no answer yet, or an older control plane)",
}

// ---- sign-in -------------------------------------------------------------

type loginView struct {
	Token   string
	Message string
	Bad     bool
	Help    signInHelp
}

// loginHelp is the sign-in page's command. The page needs no session, so
// it names only the executable (any local account can see it in the
// process list), never the state file: the status listener serves the
// state path only with its token, and this page must not widen that.
func (s *Server) loginHelp() signInHelp {
	return signInHelp{
		Commands:  signInCommands(runtime.GOOS, s.deps.Settings.Executable, ""),
		RunAs:     signInRunAs(runtime.GOOS),
		StateHint: true,
	}
}

// fullSignInHelp is the same command with --state, for signed-in pages.
func (s *Server) fullSignInHelp() signInHelp {
	return signInHelp{
		Commands: signInCommands(runtime.GOOS, s.deps.Settings.Executable, s.deps.Settings.StatePath),
		RunAs:    signInRunAs(runtime.GOOS),
	}
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request, _ *session) {
	if sess, _, _ := s.sessionFor(r); sess != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	v := loginView{}
	switch r.URL.Query().Get("m") {
	case "":
	case "expired":
		v.Message = "Your session ended (15 minutes without activity, 8 hours in total, or the agent restarted). Sign in again."
	case "out":
		v.Message = "You are signed out."
	default:
		s.renderMessage(w, r, nil, http.StatusBadRequest, "Unknown parameter", "Open the sign-in page without parameters.")
		return
	}
	s.renderLogin(w, http.StatusOK, v)
}

// renderLogin issues a fresh form token (cookie plus hidden field).
func (s *Server) renderLogin(w http.ResponseWriter, code int, v loginView) {
	v.Token = newSecret()
	v.Help = s.loginHelp()
	s.setCookie(w, s.loginCookieName(), v.Token, "/login", int(loginCookieAge/time.Second))
	p := s.basePage(nil, "Sign in", "")
	p.Body = v
	s.render(w, code, "login", p)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, _ *session) {
	codes := r.PostForm["code"]
	if len(codes) != 1 {
		s.renderLogin(w, http.StatusBadRequest, loginView{Bad: true, Message: "Enter the one-time code."})
		return
	}
	code := strings.Join(strings.Fields(codes[0]), "")
	id, reason := s.login(code)
	switch reason {
	case "locked":
		s.action("login", "locked")
		s.renderLogin(w, http.StatusTooManyRequests, loginView{Bad: true,
			Message: "Too many wrong codes. Sign-in is paused for a minute; then get the current code with \"verifyx-agentd console url\"."})
		return
	case "invalid":
		s.action("login", "denied")
		s.renderLogin(w, http.StatusUnauthorized, loginView{Bad: true,
			Message: "That code is not valid. Each code works once. Run \"verifyx-agentd console url\" for the current code."})
		return
	}
	s.action("login", "ok")
	s.setCookie(w, s.loginCookieName(), "", "/login", -1)
	s.setCookie(w, s.cookieName, id, "/", 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, _ *session) {
	if _, key, _ := s.sessionFor(r); key != ([32]byte{}) {
		s.endSession(key)
	}
	s.action("logout", "ok")
	s.setCookie(w, s.cookieName, "", "/", -1)
	seeOther(w, r, "/login", url.Values{"m": {"out"}})
}

// ---- diagnostics -------------------------------------------------------------

type checkRow struct {
	Name, Status, Duration, Summary, Hint string
}

type checksView struct {
	At       time.Time
	Duration time.Duration
	Has      bool
	Rows     []checkRow
	Running  bool
	Bridge   bool
	Tiles    []tile
	Failed   int
	Warned   int
}

func (s *Server) handleChecksPage(w http.ResponseWriter, r *http.Request, sess *session) {
	p := s.basePage(sess, "Diagnostics", "checks")
	switch r.URL.Query().Get("m") {
	case "":
	case "busy":
		p.Notice, p.NoticeBad = "A check run is already in progress. Wait for it to finish, then run the checks again.", true
	default:
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the diagnostics page without parameters.")
		return
	}
	v := checksView{Running: s.checksRunning.Load(), Bridge: s.deps.Directory != nil}
	if res := s.sessionChecks(sess); res != nil {
		v.Has, v.At, v.Duration = true, res.At, res.Duration
		counts := map[string]int{}
		for _, rep := range res.Reports {
			st := rep.Status
			if rep.Failed() {
				st = doctor.StatusFail
			}
			counts[st]++
			// Text(false): the summary without host names (Detail may hold
			// the connector network's host names; never rendered).
			v.Rows = append(v.Rows, checkRow{Name: rep.Name, Status: st,
				Duration: (time.Duration(rep.DurationMS) * time.Millisecond).String(), Summary: rep.Text(false), Hint: rep.Hint})
		}
		v.Failed, v.Warned = counts[doctor.StatusFail], counts[doctor.StatusWarn]
		v.Tiles = []tile{
			{"Checks", strconv.Itoa(len(res.Reports)), "in " + res.Duration.Round(time.Millisecond).String(), ""},
			{"Passed", strconv.Itoa(counts[doctor.StatusOK]), "", toneIf(counts[doctor.StatusOK], "ok")},
			{"Warnings", strconv.Itoa(v.Warned), "", toneIf(v.Warned, "warn")},
			{"Failed", strconv.Itoa(v.Failed), "", toneIf(v.Failed, "bad")},
			{"Skipped", strconv.Itoa(counts[doctor.StatusSkipped]), "after a failure they depend on", toneIf(counts[doctor.StatusSkipped], "off")},
		}
	}
	p.Body = v
	s.render(w, http.StatusOK, "checks", p)
}

func (s *Server) handleChecksRun(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.checksMu.TryLock() {
		s.action("checks_run", "busy")
		seeOther(w, r, "/checks", url.Values{"m": {"busy"}})
		return
	}
	s.checksRunning.Store(true)
	start := s.now()
	ctx, cancel := context.WithTimeout(r.Context(), checksTimeout)
	reports := s.deps.RunChecks(ctx)
	cancel()
	s.checksRunning.Store(false)
	s.checksMu.Unlock()
	s.setSessionChecks(sess, &checksResult{At: start, Duration: s.now().Sub(start), Reports: reports})
	outcome := "ok"
	for _, rep := range reports {
		if rep.Failed() {
			outcome = "failures"
			break
		}
	}
	s.action("checks_run", outcome)
	seeOther(w, r, "/checks", nil)
}

// ---- synced from VerifyX -----------------------------------------------------

type routeRow struct {
	Name     string
	Kind     string
	Upstream string
	Methods  string
	Paths    string
	Scopes   string
	VPC      string
}

type reportField struct{ Field, Value string }

type placeRow struct{ What, Where, How string }

type routesView struct {
	Routes     []routeRow
	Sync       card
	Report     []reportField
	ReportAt   string
	ReportSent bool
	Answer     string
	Places     []placeRow
	Bridge     bool
}

var syncNotices = map[string]struct {
	text string
	bad  bool
}{
	"ok":      {"Routes synced.", false},
	"failed":  {"The sync failed. The previous list is kept unless the control plane revoked or invalidated it; see the state below.", true},
	"limited": {"A sync ran less than 10 seconds ago. Wait a moment and try again.", true},
}

var failClosedWords = map[string]string{
	"load_failed":      "the saved list on this host could not be read",
	"unauthorized":     "the control plane no longer accepts this agent's credential",
	"forbidden":        "the control plane refused this connector",
	"not_found":        "the control plane does not know this connector (deleted?)",
	"invalid_response": "the control plane sent a list the agent could not accept",
}

func (s *Server) handleRoutesPage(w http.ResponseWriter, r *http.Request, sess *session) {
	p := s.basePage(sess, "Synced from VerifyX", "routes")
	if m := r.URL.Query().Get("m"); m != "" {
		n, ok := syncNotices[m]
		if !ok {
			s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the page without parameters.")
			return
		}
		p.Notice, p.NoticeBad = n.text, n.bad
	}
	list := s.deps.Routes()
	sort.Slice(list, func(i, j int) bool { return list[i].RouteName < list[j].RouteName })
	snap := s.deps.Status.Snapshot()
	st := snap.Routes
	v := routesView{Bridge: s.deps.Directory != nil}
	state := okOr(!st.FailClosed && st.LastSyncSuccessAt != nil && st.LastSyncErrorKind == "")
	if st.FailClosed {
		state = "bad"
	}
	v.Sync = badge(card{ID: "sync-h", Name: "Route list", State: state, Rows: []row{
		{"Routes allowed", strconv.Itoa(st.Count)},
		{"Agent routes", strconv.Itoa(st.CountByKind[status.RouteKindAgent])},
		{"First-party routes", strconv.Itoa(st.CountByKind[status.RouteKindFirstParty])},
		{"Last sync attempt", when(st.LastSyncAttemptAt)},
		{"Last successful sync", when(st.LastSyncSuccessAt)},
		{"Last sync error", orDash(st.LastSyncErrorKind)},
	}})
	if st.FailClosed {
		reason := failClosedWords[st.FailClosedReason]
		if reason == "" {
			reason = st.FailClosedReason
		}
		v.Sync.Rows = append(v.Sync.Rows, row{"Denying every route", "yes, because " + reason})
		v.Sync.Word = "Denying all routes"
	} else {
		v.Sync.Rows = append(v.Sync.Rows, row{"Denying every route", "no"})
	}
	for _, rt := range list {
		v.Routes = append(v.Routes, routeRow{
			Name: rt.RouteName, Kind: kindOf(rt), Upstream: rt.Upstream,
			Methods: orAll(rt.Allow.Methods), Paths: orAll(rt.Allow.Paths),
			Scopes: orNone(rt.RequiredGrantScopes), VPC: orDash(rt.VpcType),
		})
	}
	v.Answer = healthReportWords[snap.ControlPlane.HealthReport]
	if s.deps.LastReport != nil {
		if rep := s.deps.LastReport(); rep != nil {
			v.ReportSent, v.ReportAt = true, at(rep.At)
			v.Report = reportFields(rep.Health)
		}
	}
	v.Places = places(v.Bridge)
	p.Body = v
	s.render(w, http.StatusOK, "routes", p)
}

// reportFields lists the health report's fields as sent, except the
// connector transport's version tag (agent-to-service only; see package
// heartbeat).
func reportFields(h heartbeatHealth) []reportField {
	out := []reportField{{"overall", orDash(h.Overall)}, {"reasons", orNone(h.Reasons)}}
	if h.UptimeSeconds != nil {
		out = append(out, reportField{"uptime_seconds", strconv.FormatInt(*h.UptimeSeconds, 10)})
	}
	out = append(out, reportField{"os", orDash(h.OS)}, reportField{"arch", orDash(h.Arch)})
	if t := h.Tunnel; t != nil {
		out = append(out, reportField{"tunnel.ready", yesNo(t.Ready, "unknown (not sent)")},
			reportField{"tunnel.connections", strconv.Itoa(t.Connections)})
	}
	if rt := h.Routes; rt != nil {
		out = append(out, reportField{"routes.count", strconv.Itoa(rt.Count)},
			reportField{"routes.agent", strconv.Itoa(rt.Agent)},
			reportField{"routes.first_party", strconv.Itoa(rt.FirstParty)},
			reportField{"routes.fail_closed", strconv.FormatBool(rt.FailClosed)})
	}
	if b := h.Bridge; b != nil {
		out = append(out, reportField{"bridge.enabled", strconv.FormatBool(b.Enabled)})
		if b.Enabled {
			tls := b.TLSMode
			if tls == "" {
				tls = "null"
			}
			out = append(out, reportField{"bridge.ldap_reachable", yesNo(b.LDAPReachable, "null (not checked yet)")},
				reportField{"bridge.tls_mode", tls},
				reportField{"bridge.open_cursors", strconv.Itoa(b.OpenCursors)},
				reportField{"bridge.denied_requests", strconv.FormatInt(b.DeniedRequests, 10)})
		}
	}
	skew := "not sent (not measured yet)"
	if h.ClockSkewSeconds != nil {
		skew = strconv.FormatInt(*h.ClockSkewSeconds, 10)
	}
	return append(out, reportField{"clock_skew_seconds", skew})
}

// places says, for each group of settings, where it is defined.
func places(bridgeOn bool) []placeRow {
	rows := []placeRow{
		{"Routes this connector may reach (upstreams, methods, paths, grant scopes)", "VerifyX", "Edited in the VerifyX console; this agent pulls the list every 30 seconds (Sync now above)."},
		{"Which sign-in names use this directory, and who may use it", "VerifyX", "The tenant's connection settings in the VerifyX console."},
		{"The connector's identity (connector id, credential)", "This agent", "The state file, written once by \"verifyx-agentd enroll\"."},
	}
	if bridgeOn {
		rows = append(rows,
			placeRow{"Directory server, TLS, base DN", "Bridge config file on this host", "ldap.url, ldap.start_tls, ldap.server_name, ldap.ca_file, ldap.base_dn."},
			placeRow{"Service account", "Bridge config file on this host", "ldap.bind_dn and the bind password file or variable; never sent to VerifyX."},
			placeRow{"Attributes VerifyX may read and search", "Bridge config file on this host", "ldap.allowed_attributes, login_attributes, default_attributes."},
			placeRow{"Sign-in limits", "Bridge config file on this host", "auth.max_failures, failure_window, cooldown, max_concurrent, rate_per_minute; capped by the directory's lockout policy."},
			placeRow{"Password-encryption key", "This agent", "bridge-hpke.key beside the state file; rotated with \"verifyx-agentd bridge key rotate\"; only the public key goes to VerifyX."},
		)
	} else {
		rows = append(rows, placeRow{"Directory bridge (directory server, service account, attributes, limits)", "Bridge config file on this host", "Off: start the agent with --bridge-config to enable it."})
	}
	return rows
}

func kindOf(r allowlist.Route) string {
	if r.Kind == "" {
		return allowlist.KindAgent
	}
	return r.Kind
}

func orAll(v []string) string {
	if len(v) == 0 {
		return "all"
	}
	return strings.Join(v, ", ")
}

func orNone(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ", ")
}

func (s *Server) handleRoutesSync(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.syncLimit.allow(s.now()) {
		s.action("routes_sync", "rate_limited")
		seeOther(w, r, "/routes", url.Values{"m": {"limited"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), syncTimeout)
	err := s.deps.SyncRoutes(ctx)
	cancel()
	if err != nil {
		s.action("routes_sync", "failed")
		seeOther(w, r, "/routes", url.Values{"m": {"failed"}})
		return
	}
	s.action("routes_sync", "ok")
	seeOther(w, r, "/routes", url.Values{"m": {"ok"}})
}

// ---- configuration ---------------------------------------------------------

type configView struct {
	Settings      Settings
	ConsoleListen string
	Bridge        *bridge.EffectiveConfig
	Verify        *bridge.VerifySettings
	KeyFile       string
}

func (s *Server) handleConfigPage(w http.ResponseWriter, _ *http.Request, sess *session) {
	v := configView{Settings: s.deps.Settings, ConsoleListen: s.addr}
	if s.deps.Directory != nil {
		e := s.deps.Directory.Effective()
		v.Bridge = &e
		vs := s.deps.Directory.VerifySettings()
		v.Verify = &vs
		v.KeyFile = keyFile(s.deps.Settings.StatePath)
	}
	p := s.basePage(sess, "Configuration", "config")
	p.Body = v
	s.render(w, http.StatusOK, "config", p)
}

// ---- events ------------------------------------------------------------------

const logsPerPage = 50

var (
	eventFilterPattern = regexp.MustCompile(`^[a-z0-9_]{0,64}$`)
	levels             = map[string]bool{"": true, "debug": true, "info": true, "warn": true, "error": true}
)

type logRow struct {
	Time      time.Time
	Level     string
	LevelCls  string
	Event     string
	RequestID string
	Fields    string
}

type logsView struct {
	Level, Event   string
	Rows           []logRow
	Page, Pages    int
	Total          int
	PrevURL        string
	NextURL        string
	LevelOptions   []string
	FilterRejected bool
}

var levelClass = map[string]string{"debug": "off", "info": "info", "warn": "warn", "error": "bad"}

func (s *Server) handleLogsPage(w http.ResponseWriter, r *http.Request, sess *session) {
	q := r.URL.Query()
	level, event, pageStr := q.Get("level"), q.Get("event"), q.Get("page")
	page := 1
	if pageStr != "" {
		n, err := strconv.Atoi(pageStr)
		if err != nil || n < 1 || n > 1000 {
			s.renderMessage(w, r, sess, http.StatusBadRequest, "Invalid page number", "Use a page number from the links at the bottom of the events page.")
			return
		}
		page = n
	}
	if !levels[level] || !eventFilterPattern.MatchString(event) {
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Invalid filter",
			"Choose a level from the list, and type an event name with lower-case letters, digits and underscores only.")
		return
	}
	events := s.deps.Status.Events()
	var rows []logRow
	for i := len(events) - 1; i >= 0; i-- { // newest first
		e := events[i]
		if level != "" && e.Level != level {
			continue
		}
		if event != "" && !strings.Contains(e.Event, event) {
			continue
		}
		reqID, _ := e.Fields["request_id"].(string)
		rows = append(rows, logRow{Time: e.Time, Level: e.Level, LevelCls: levelClass[e.Level], Event: e.Event,
			RequestID: reqID, Fields: formatFields(e.Fields, "request_id")})
	}
	v := logsView{Level: level, Event: event, Total: len(rows), Page: page, LevelOptions: []string{"debug", "info", "warn", "error"}}
	v.Pages = max(1, (len(rows)+logsPerPage-1)/logsPerPage)
	if page > v.Pages {
		page = v.Pages
		v.Page = page
	}
	start := (page - 1) * logsPerPage
	v.Rows = rows[start:min(start+logsPerPage, len(rows))]
	link := func(n int) string {
		q := url.Values{}
		if level != "" {
			q.Set("level", level)
		}
		if event != "" {
			q.Set("event", event)
		}
		q.Set("page", strconv.Itoa(n))
		return "/logs?" + q.Encode()
	}
	if page > 1 {
		v.PrevURL = link(page - 1)
	}
	if page < v.Pages {
		v.NextURL = link(page + 1)
	}
	p := s.basePage(sess, "Events", "logs")
	p.Body = v
	s.render(w, http.StatusOK, "logs", p)
}

// formatFields prints the allow-listed fields as key=value, sorted, without
// the keys in skip.
func formatFields(f map[string]any, skip ...string) string {
	if len(f) == 0 {
		return ""
	}
	keys := make([]string, 0, len(f))
	for k := range f {
		if status.AllowedEventField(k) && !contains(skip, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, f[k]))
	}
	return strings.Join(parts, " ")
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---- support bundle --------------------------------------------------------

type bundleView struct {
	Files  []bundle.File
	Bridge bool
	SignIn signInHelp
}

func (s *Server) handleBundlePage(w http.ResponseWriter, r *http.Request, sess *session) {
	p := s.basePage(sess, "Support", "bundle")
	switch r.URL.Query().Get("m") {
	case "":
	case "limited":
		p.Notice, p.NoticeBad = "A bundle was built less than 30 seconds ago. Wait a moment and try again.", true
	case "failed":
		p.Notice, p.NoticeBad = "The bundle could not be built. Run \"verifyx-agentd bundle\" on the host and read its error.", true
	default:
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the support page without parameters.")
		return
	}
	p.Body = bundleView{Files: bundle.Contents, Bridge: s.deps.Directory != nil, SignIn: s.fullSignInHelp()}
	s.render(w, http.StatusOK, "bundle", p)
}

func (s *Server) handleBundleDownload(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.bundleLimit.allow(s.now()) {
		s.action("bundle_download", "rate_limited")
		seeOther(w, r, "/bundle", url.Values{"m": {"limited"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), bundleTimeout)
	defer cancel()
	var buf bytes.Buffer
	if err := s.deps.WriteBundle(ctx, &buf); err != nil {
		s.action("bundle_download", "failed")
		seeOther(w, r, "/bundle", url.Values{"m": {"failed"}})
		return
	}
	s.action("bundle_download", "ok")
	name := "verifyx-agentd-support-" + s.now().UTC().Format("20060102T150405Z") + ".zip"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// humanAge renders a key age as days, hours or minutes.
func humanAge(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return strconv.Itoa(int(d.Hours()/24)) + " days"
	case d >= 2*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " hours"
	case d >= 0:
		return strconv.Itoa(int(d.Minutes())) + " minutes"
	default:
		return "0 minutes"
	}
}
