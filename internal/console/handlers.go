package console

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

func (s *Server) handleCSS(w http.ResponseWriter, _ *http.Request, _ *session) {
	css, err := assets.ReadFile("static/console.css")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(css)
}

// ---- sign-in -------------------------------------------------------------

type loginView struct {
	Token   string
	Message string
	Bad     bool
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

// ---- overview --------------------------------------------------------------

type row struct{ Key, Value string }

type card struct {
	Name  string
	State string // "ok", "attention", "off"
	Rows  []row
}

type reasonView struct {
	Code    string
	Summary string
	Action  string
}

type overviewView struct {
	Snap    status.Snapshot
	Reasons []reasonView
	Cards   []card
}

var refreshChoices = map[string]int{"": 0, "10": 10, "30": 30, "60": 60}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, sess *session) {
	refresh, ok := refreshChoices[r.URL.Query().Get("refresh")]
	if !ok {
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown refresh interval", "Use 10, 30 or 60 seconds, or turn refresh off.")
		return
	}
	snap := s.deps.Status.Snapshot()
	v := overviewView{Snap: snap, Cards: cards(snap)}
	for _, code := range snap.Overall.Reasons {
		e := status.Explain(code)
		v.Reasons = append(v.Reasons, reasonView{Code: code, Summary: e.Summary, Action: e.Action})
	}
	p := s.basePage(sess, "Overview", "overview")
	p.Refresh = refresh
	p.Body = v
	s.render(w, http.StatusOK, "overview", p)
}

func when(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func okOr(ok bool) string {
	if ok {
		return "ok"
	}
	return "attention"
}

func cards(s status.Snapshot) []card {
	cp := s.ControlPlane
	hb := card{Name: "Control plane", State: okOr(cp.LastAttemptAt != nil && cp.ConsecutiveFailures == 0), Rows: []row{
		{"Host", s.Agent.ControlPlaneHost},
		{"Last heartbeat sent", when(cp.LastAttemptAt)},
		{"Last heartbeat accepted", when(cp.LastSuccessAt)},
		{"Failures in a row", strconv.Itoa(cp.ConsecutiveFailures)},
		{"Health report", healthReportWords[cp.HealthReport]},
		{"Clock skew", skewWords(cp.ClockSkewSeconds)},
	}}
	if cp.LastErrorKind != "" {
		hb.Rows = append(hb.Rows, row{"Last error", cp.LastErrorKind})
	}

	t := s.Tunnel
	ready := "unknown"
	if t.Ready != nil {
		ready = map[bool]string{true: "yes", false: "no"}[*t.Ready]
	}
	tunnel := card{Name: "Tunnel", State: okOr(t.State == status.TunnelRunning && t.Ready != nil && *t.Ready), Rows: []row{
		{"Transport", t.State},
		{"Connected to the connector network", ready},
		{"Connections", strconv.Itoa(t.Connections)},
		{"Restarts", strconv.Itoa(t.RestartCount)},
		{"Transport version", orDash(t.TransportVersion)},
		{"Readiness last read", when(t.LastMetricsReadAt)},
	}}
	if t.LastExitReason != "" {
		tunnel.Rows = append(tunnel.Rows, row{"Last exit", t.LastExitReason})
	}

	rt := s.Routes
	routes := card{Name: "Routes", State: okOr(!rt.FailClosed && rt.LastSyncSuccessAt != nil && rt.LastSyncErrorKind == ""), Rows: []row{
		{"Allowed routes", strconv.Itoa(rt.Count)},
		{"Agent routes", strconv.Itoa(rt.CountByKind[status.RouteKindAgent])},
		{"First-party routes", strconv.Itoa(rt.CountByKind[status.RouteKindFirstParty])},
		{"Last sync", when(rt.LastSyncSuccessAt)},
	}}
	if rt.LastSyncErrorKind != "" {
		routes.Rows = append(routes.Rows, row{"Last sync error", rt.LastSyncErrorKind})
	}
	if rt.FailClosed {
		routes.Rows = append(routes.Rows, row{"Denying all routes", rt.FailClosedReason})
	}

	b := s.Bridge
	bridgeCard := card{Name: "Directory bridge", State: "off", Rows: []row{{"Enabled", "no"}}}
	jwks := card{Name: "Token keys (JWKS)", State: "off", Rows: []row{{"Used by", "the directory bridge, which is off"}}}
	if b.Enabled {
		reach := "not checked yet"
		if b.LDAPReachable != nil {
			reach = map[bool]string{true: "yes", false: "no"}[*b.LDAPReachable]
		}
		bridgeCard = card{Name: "Directory bridge", State: okOr(b.LDAPReachable == nil || *b.LDAPReachable), Rows: []row{
			{"Listening on", b.Listen},
			{"Directory", b.LDAPServerName + " (" + b.LDAPTLSMode + ")"},
			{"Directory reachable", reach},
			{"Last health check", when(b.LDAPCheckedAt)},
			{"Open paged searches", strconv.Itoa(b.OpenCursors)},
			{"Requests allowed", strconv.FormatUint(b.Requests.Authorized, 10)},
			{"Requests denied", strconv.FormatUint(b.Requests.Denied, 10)},
		}}
		fetched := "not fetched yet"
		if b.JWKS.LastFetchOK != nil {
			fetched = map[bool]string{true: "ok", false: "failed"}[*b.JWKS.LastFetchOK]
		}
		jwks = card{Name: "Token keys (JWKS)", State: okOr(b.JWKS.LastFetchOK == nil || *b.JWKS.LastFetchOK), Rows: []row{
			{"Last fetch", fetched},
			{"Last fetch at", when(b.JWKS.LastFetchAt)},
			{"Last success", when(b.JWKS.LastSuccessAt)},
			{"Signing keys", strconv.Itoa(b.JWKS.KeyCount)},
		}}
	}
	return []card{hb, tunnel, routes, bridgeCard, jwks}
}

var healthReportWords = map[string]string{
	status.HealthReportStored:   "stored by the control plane",
	status.HealthReportRejected: "rejected by the control plane (the heartbeat still counted)",
	status.HealthReportAbsent:   "not received by the control plane",
	status.HealthReportUnknown:  "unknown (no answer yet, or an older control plane)",
}

func skewWords(sec *int64) string {
	if sec == nil {
		return "not measured yet"
	}
	return fmt.Sprintf("%+d s (this host minus the control plane)", *sec)
}

func orDash(v string) string {
	if v == "" {
		return "–"
	}
	return v
}

// ---- checks ----------------------------------------------------------------

type checksView struct {
	Result  *checksResult
	Running bool
	Bridge  bool
	Failed  int
	Warned  int
}

func (s *Server) handleChecksPage(w http.ResponseWriter, r *http.Request, sess *session) {
	p := s.basePage(sess, "Checks", "checks")
	switch r.URL.Query().Get("m") {
	case "":
	case "busy":
		p.Notice, p.NoticeBad = "A check run is already in progress. Wait for it to finish, then run the checks again.", true
	default:
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the checks page without parameters.")
		return
	}
	v := checksView{Result: s.sessionChecks(sess), Running: s.checksRunning.Load(), Bridge: s.deps.Directory != nil}
	if v.Result != nil {
		for _, rep := range v.Result.Reports {
			switch {
			case rep.Failed():
				v.Failed++
			case rep.Status == doctor.StatusWarn:
				v.Warned++
			}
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

// ---- routes ----------------------------------------------------------------

type routeRow struct {
	Name     string
	Kind     string
	Upstream string
	Methods  string
	Paths    string
}

type routesView struct {
	Routes []routeRow
	State  status.Routes
}

var syncNotices = map[string]struct {
	text string
	bad  bool
}{
	"ok":      {"Routes synced.", false},
	"failed":  {"The sync failed. The previous list is kept unless the control plane revoked or invalidated it; see the state below.", true},
	"limited": {"A sync ran less than 10 seconds ago. Wait a moment and try again.", true},
}

func (s *Server) handleRoutesPage(w http.ResponseWriter, r *http.Request, sess *session) {
	p := s.basePage(sess, "Routes", "routes")
	if m := r.URL.Query().Get("m"); m != "" {
		n, ok := syncNotices[m]
		if !ok {
			s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the routes page without parameters.")
			return
		}
		p.Notice, p.NoticeBad = n.text, n.bad
	}
	list := s.deps.Routes()
	sort.Slice(list, func(i, j int) bool { return list[i].RouteName < list[j].RouteName })
	v := routesView{State: s.deps.Status.Snapshot().Routes}
	for _, rt := range list {
		v.Routes = append(v.Routes, routeRow{
			Name: rt.RouteName, Kind: kindOf(rt), Upstream: rt.Upstream,
			Methods: orAll(rt.Allow.Methods), Paths: orAll(rt.Allow.Paths),
		})
	}
	p.Body = v
	s.render(w, http.StatusOK, "routes", p)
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

// ---- directory -------------------------------------------------------------

const (
	defaultTestFilter = "(objectClass=*)"
	testPageSize      = 100
	shownEntries      = 5
	maxFilterInput    = 4096
)

type resultView struct {
	Kind    string // "test" or "lookup"
	Count   int
	More    bool
	Entries []bridge.QueryEntry
	Groups  []string
}

type directoryView struct {
	Config          bridge.EffectiveConfig
	Host            string
	Cert            *certResult
	State           status.Bridge
	DenyReasons     []row
	Verify          bridge.VerifySettings
	AuthResults     []row
	KeyAge          string
	LoginAttributes []string
	Filter          string
	Scope           string
	LookupAttribute string
	LookupValue     string
	Result          *resultView
	Error           string
}

func (s *Server) directoryView() directoryView {
	d := s.deps.Directory
	cfg := d.Effective()
	v := directoryView{Config: cfg, LoginAttributes: d.LoginAttributes(), Filter: defaultTestFilter, Scope: "sub"}
	if u, err := url.Parse(cfg.LDAP.URL); err == nil {
		v.Host = u.Host
	}
	if len(v.LoginAttributes) > 0 {
		v.LookupAttribute = v.LoginAttributes[0]
	}
	s.mu.Lock()
	v.Cert = s.lastCert
	s.mu.Unlock()
	v.State = s.deps.Status.Snapshot().Bridge
	for reason, n := range v.State.Requests.DeniedByReason {
		v.DenyReasons = append(v.DenyReasons, row{reason, strconv.FormatUint(n, 10)})
	}
	sort.Slice(v.DenyReasons, func(i, j int) bool { return v.DenyReasons[i].Key < v.DenyReasons[j].Key })
	v.Verify = d.VerifySettings()
	for code, n := range v.State.Authentications.ByResult {
		v.AuthResults = append(v.AuthResults, row{code, strconv.FormatUint(n, 10)})
	}
	sort.Slice(v.AuthResults, func(i, j int) bool { return v.AuthResults[i].Key < v.AuthResults[j].Key })
	if k := v.State.HPKEKey.CreatedAt; k != nil {
		v.KeyAge = humanAge(s.now().Sub(*k))
	}
	return v
}

func (s *Server) handleDirectoryPage(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off",
			"Start the agent with --bridge-config to enable the directory bridge and this page.")
		return
	}
	p := s.basePage(sess, "Directory", "directory")
	if m := r.URL.Query().Get("m"); m != "" {
		switch m {
		case "cert-limited":
			p.Notice, p.NoticeBad = "The certificate was read less than 10 seconds ago. Wait a moment and try again.", true
		default:
			s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the directory page without parameters.")
			return
		}
	}
	p.Body = s.directoryView()
	s.render(w, http.StatusOK, "directory", p)
}

// failureMessages explains search refusals and directory errors.
var failureMessages = map[string]string{
	"filter_attribute_not_allowed":       "The filter uses an attribute that is not on the allow-list (ldap.allowed_attributes in the bridge config).",
	"attribute_not_allowed":              "An attribute is not on the allow-list (ldap.allowed_attributes in the bridge config).",
	"malformed_filter":                   "The filter is not a valid LDAP filter. Use the RFC 4515 form, for example (objectClass=user).",
	"bad_filter_length":                  "Enter a filter of at most 4096 characters.",
	"filter_too_complex":                 "The filter has too many parts. Simplify it.",
	"matching_rule_not_allowed":          "The filter uses a matching rule the bridge does not allow.",
	"dn_attributes_not_allowed":          "The filter uses :dn:, which the bridge does not allow.",
	"extensible_match_without_attribute": "An extensible match in the filter must name an attribute.",
	"bad_scope":                          "Choose a scope: base, one level or subtree.",
	"lookup_attribute_not_allowed":       "Choose a sign-in attribute from the list.",
	"bad_lookup_value":                   "Enter a value of 1 to 256 characters.",
	"page_size_out_of_range":             "The page size is outside the bridge's limit.",
	"unavailable":                        "The directory could not be reached. Run the checks to see whether TCP, TLS or the bind fails.",
	"bind_failed":                        "The directory rejected the service account. Check ldap.bind_dn and the bind password.",
	"result_too_large":                   "The result is larger than the bridge returns in one page. Narrow the filter.",
	"search_failed":                      "The directory refused the search. Check that the base DN exists and the service account may read it.",
}

func failureMessage(code string) string {
	if m, ok := failureMessages[code]; ok {
		return m
	}
	return "The search was refused (" + code + ")."
}

// oneField returns the single value of a form field, or "" and false when
// it is missing or repeated.
func oneField(r *http.Request, name string) (string, bool) {
	v := r.PostForm[name]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

var scopes = map[string]bool{"base": true, "one": true, "sub": true}

func (s *Server) handleDirectoryTest(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off", "Start the agent with --bridge-config to use this tool.")
		return
	}
	v := s.directoryView()
	filter, ok1 := oneField(r, "filter")
	scope, ok2 := oneField(r, "scope")
	filter = strings.TrimSpace(filter)
	v.Filter, v.Scope = filter, scope
	p := s.basePage(sess, "Directory", "directory")
	if !ok1 || !ok2 || filter == "" || len(filter) > maxFilterInput || !scopes[scope] {
		s.action("directory_test", "invalid_input")
		v.Error = "Enter a filter (at most 4096 characters) and choose a scope."
		p.Body = v
		s.render(w, http.StatusBadRequest, "directory", p)
		return
	}
	if !s.dirLimit.allow(s.now()) {
		s.action("directory_test", "rate_limited")
		v.Error = "Too many directory queries in the last minute. Wait a moment and try again."
		p.Body = v
		s.render(w, http.StatusTooManyRequests, "directory", p)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimout)
	defer cancel()
	res, err := s.deps.Directory.Query(ctx, bridge.Query{Scope: scope, Filter: filter, PageSize: min(testPageSize, v.Config.MaxPageSize)})
	if err != nil {
		code := bridge.QueryFailure(err)
		outcome := "failed"
		status := http.StatusBadGateway
		if bridge.IsRejected(err) {
			outcome, status = "rejected", http.StatusBadRequest
		}
		s.action("directory_test", outcome)
		v.Error = failureMessage(code)
		p.Body = v
		s.render(w, status, "directory", p)
		return
	}
	s.action("directory_test", "ok")
	shown := res.Entries
	if len(shown) > shownEntries {
		shown = shown[:shownEntries]
	}
	v.Result = &resultView{Kind: "test", Count: len(res.Entries), More: res.More, Entries: shown}
	p.Body = v
	s.render(w, http.StatusOK, "directory", p)
}

func (s *Server) handleDirectoryLookup(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off", "Start the agent with --bridge-config to use this tool.")
		return
	}
	v := s.directoryView()
	attr, ok1 := oneField(r, "attribute")
	value, ok2 := oneField(r, "value")
	v.LookupAttribute = attr
	p := s.basePage(sess, "Directory", "directory")
	allowed := false
	for _, a := range v.LoginAttributes {
		allowed = allowed || a == attr
	}
	if !ok1 || !ok2 || !allowed || value == "" || len(value) > 256 {
		s.action("directory_lookup", "invalid_input")
		v.Error = "Choose a sign-in attribute and enter a value of 1 to 256 characters."
		p.Body = v
		s.render(w, http.StatusBadRequest, "directory", p)
		return
	}
	v.LookupValue = value
	if !s.dirLimit.allow(s.now()) {
		s.action("directory_lookup", "rate_limited")
		v.Error = "Too many directory queries in the last minute. Wait a moment and try again."
		p.Body = v
		s.render(w, http.StatusTooManyRequests, "directory", p)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimout)
	defer cancel()
	res, err := s.deps.Directory.Lookup(ctx, attr, value)
	if err != nil {
		outcome, status := "failed", http.StatusBadGateway
		if bridge.IsRejected(err) {
			outcome, status = "rejected", http.StatusBadRequest
		}
		s.action("directory_lookup", outcome)
		v.Error = failureMessage(bridge.QueryFailure(err))
		p.Body = v
		s.render(w, status, "directory", p)
		return
	}
	s.action("directory_lookup", "ok")
	rv := &resultView{Kind: "lookup", Count: len(res.Entries), More: res.More}
	if len(res.Entries) > 0 {
		rv.Entries = res.Entries[:1]
		for _, a := range res.Entries[0].Attributes {
			if strings.EqualFold(a.Name, "memberOf") || strings.HasPrefix(strings.ToLower(a.Name), "memberof;") {
				rv.Groups = append(rv.Groups, a.Values...)
			}
		}
	}
	v.Result = rv
	p.Body = v
	s.render(w, http.StatusOK, "directory", p)
}

func (s *Server) handleDirectoryCertificate(w http.ResponseWriter, r *http.Request, sess *session) {
	if s.deps.Directory == nil {
		s.renderMessage(w, r, sess, http.StatusNotFound, "Directory bridge is off", "Start the agent with --bridge-config to use this tool.")
		return
	}
	if !s.certLimit.allow(s.now()) {
		s.action("directory_certificate", "rate_limited")
		seeOther(w, r, "/directory", url.Values{"m": {"cert-limited"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimout)
	defer cancel()
	info, err := s.deps.Directory.ProbeTLS(ctx)
	res := &certResult{At: s.now(), Info: info}
	outcome := "ok"
	if err != nil {
		outcome = "failed"
		res.Info = nil
		res.Err = "The TLS connection failed. Check ldap.ca_file and ldap.server_name, then run the checks for detail."
	}
	s.mu.Lock()
	s.lastCert = res
	s.mu.Unlock()
	s.action("directory_certificate", outcome)
	seeOther(w, r, "/directory", nil)
}

// ---- configuration ---------------------------------------------------------

type configView struct {
	Settings      Settings
	ConsoleListen string
	Bridge        *bridge.EffectiveConfig
	Verify        *bridge.VerifySettings
}

func (s *Server) handleConfigPage(w http.ResponseWriter, _ *http.Request, sess *session) {
	v := configView{Settings: s.deps.Settings, ConsoleListen: s.addr}
	if s.deps.Directory != nil {
		e := s.deps.Directory.Effective()
		v.Bridge = &e
		vs := s.deps.Directory.VerifySettings()
		v.Verify = &vs
	}
	p := s.basePage(sess, "Configuration", "config")
	p.Body = v
	s.render(w, http.StatusOK, "config", p)
}

// ---- logs ------------------------------------------------------------------

const logsPerPage = 50

var (
	eventFilterPattern = regexp.MustCompile(`^[a-z0-9_]{0,64}$`)
	levels             = map[string]bool{"": true, "debug": true, "info": true, "warn": true, "error": true}
)

type logRow struct {
	Time   time.Time
	Level  string
	Event  string
	Fields string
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

func (s *Server) handleLogsPage(w http.ResponseWriter, r *http.Request, sess *session) {
	q := r.URL.Query()
	level, event, pageStr := q.Get("level"), q.Get("event"), q.Get("page")
	page := 1
	if pageStr != "" {
		n, err := strconv.Atoi(pageStr)
		if err != nil || n < 1 || n > 1000 {
			s.renderMessage(w, r, sess, http.StatusBadRequest, "Invalid page number", "Use a page number from the links at the bottom of the logs page.")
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
		rows = append(rows, logRow{Time: e.Time, Level: e.Level, Event: e.Event, Fields: formatFields(e.Fields)})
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
	p := s.basePage(sess, "Logs", "logs")
	p.Body = v
	s.render(w, http.StatusOK, "logs", p)
}

func formatFields(f map[string]any) string {
	if len(f) == 0 {
		return ""
	}
	keys := make([]string, 0, len(f))
	for k := range f {
		if status.AllowedEventField(k) {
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

// ---- support bundle --------------------------------------------------------

func (s *Server) handleBundlePage(w http.ResponseWriter, r *http.Request, sess *session) {
	p := s.basePage(sess, "Support bundle", "bundle")
	switch r.URL.Query().Get("m") {
	case "":
	case "limited":
		p.Notice, p.NoticeBad = "A bundle was built less than 30 seconds ago. Wait a moment and try again.", true
	case "failed":
		p.Notice, p.NoticeBad = "The bundle could not be built. Run \"verifyx-agentd bundle\" on the host and read its error.", true
	default:
		s.renderMessage(w, r, sess, http.StatusBadRequest, "Unknown parameter", "Open the support bundle page without parameters.")
		return
	}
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
