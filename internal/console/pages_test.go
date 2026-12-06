package console

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// populate fills the registry so every page renders its full layout
// (charts, tables, cards) rather than its empty states.
func populate(h *harness) {
	h.reg.TunnelState(status.TunnelRunning, "", "127.0.0.1:1")
	ready := true
	h.reg.TunnelReadiness(&ready, 4, "")
	for i := range 5 {
		h.reg.HeartbeatRoundTrip(time.Duration(40+i) * time.Millisecond)
		h.reg.HeartbeatResult(200, "")
	}
	h.reg.EnableBridge(status.BridgeInfo{Listen: "127.0.0.1:7391", LDAPTLSMode: "ldaps", LDAPServerName: "dc1.corp.example"}, nil)
	h.reg.BridgeLDAPHealth(true, "")
	h.reg.BridgeDirectoryInfo("active_directory", 5)
	h.reg.BridgeJWKSFetch(true, []string{"kid-a", "kid-b"})
	h.reg.BridgeHPKEKey("hpke-kid-1", h.clock.now().Add(-48*time.Hour), "hpke-kid-0", nil)
	for i, r := range []string{"ok", "ok", "invalid_credentials", "throttled", "directory_unavailable"} {
		h.reg.BridgeAuthentication(r, time.Duration(10*(i+1))*time.Millisecond)
	}
	h.reg.BridgeAuth(true, "")
	h.reg.BridgeAuth(false, "bad_aud")
	h.reg.BridgeLockoutPolicy("domain", 10, 600, 10, 8, 600)
	h.reg.Ring().Add(status.Event{Time: h.clock.now(), Level: "info", Event: "agentd_transport_connected", Fields: map[string]any{"connections": 1}})
	h.reg.Ring().Add(status.Event{Time: h.clock.now(), Level: "info", Event: "bridge_request", Fields: map[string]any{"request_id": "req-0123456789", "status": 200}})
	up := int64(10)
	h.report.Store(&SentReport{At: h.clock.now(), Health: heartbeat.Health{Overall: "ok", UptimeSeconds: &up, OS: "linux", Arch: "amd64",
		Tunnel: &heartbeat.TunnelHealth{Ready: &ready, Connections: 4, TransportVersion: "2026.11.1-TRANSPORT-TAG"},
		Routes: &heartbeat.RouteHealth{Count: 1, Agent: 1}, Bridge: &heartbeat.BridgeHealth{Enabled: true, TLSMode: "ldaps"}}})
}

func TestNewPagesNeedASession(t *testing.T) {
	h := newHarness(t)
	for _, p := range getPages {
		r := h.get(p)
		if r.code != http.StatusSeeOther || r.header.Get("Location") != "/login" {
			t.Errorf("GET %s without a session = %d %s", p, r.code, r.header.Get("Location"))
		}
		if strings.Contains(r.body, "conn_test") {
			t.Errorf("GET %s without a session shows agent data", p)
		}
	}
}

func TestEveryPageIsWellFormedWithData(t *testing.T) {
	h := newHarness(t)
	populate(h)
	csrf := h.login()
	h.post("/checks/run", csrf, nil)
	for _, p := range getPages {
		r := h.get(p)
		if r.code != http.StatusOK {
			t.Fatalf("GET %s = %d", p, r.code)
		}
		wellFormed(t, p, r.body)
	}
	lookup := h.post("/directory/lookup", csrf, url.Values{"attribute": {"sAMAccountName"}, "value": {"ada"}})
	wellFormed(t, "lookup", lookup.body)
	if !strings.Contains(lookup.body, "Filter built") || !strings.Contains(lookup.body, "Entries found: 0") || !strings.Contains(lookup.body, "Groups resolved: 0") {
		t.Fatalf("lookup steps missing:\n%s", lookup.body)
	}
	if body := h.get("/activity").body; strings.Count(body, "<svg") != 3 {
		t.Errorf("activity page has %d charts, want 3 (results, latency, denials)", strings.Count(body, "<svg"))
	}
	if body := h.get("/connection").body; !strings.Contains(body, "<svg") || !strings.Contains(body, "Connected to the connector network") {
		t.Error("connection page misses the round-trip chart or the history")
	}
}

var (
	inlineHandler = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
	externalRef   = regexp.MustCompile(`(?i)(src|href|action)\s*=\s*"(https?:|//|data:|javascript:)`)
	styleAttr     = regexp.MustCompile(`(?i)<[^>]*\sstyle\s*=`)
)

// No page has script, an inline handler, an inline style (the CSP would
// refuse it anyway) or a reference to anything outside the console.
func TestNoScriptInlineStyleOrExternalResource(t *testing.T) {
	h := newHarness(t)
	populate(h)
	csrf := h.login()
	h.post("/checks/run", csrf, nil)
	h.post("/directory/certificate", csrf, nil)
	pages := map[string]string{"login": h.do(req{method: http.MethodGet, path: "/login", noJar: true}).body}
	for _, p := range append(getPages, "/nope", "/?refresh=10") {
		pages[p] = h.get(p).body
	}
	pages["lookup"] = h.post("/directory/lookup", csrf, url.Values{"attribute": {"sAMAccountName"}, "value": {"ada"}}).body
	pages["off"] = newHarnessLoggedIn(t, options{noDirectory: true}).get("/").body
	for name, body := range pages {
		low := strings.ToLower(body)
		switch {
		case strings.Contains(low, "<script"):
			t.Errorf("%s has a script element", name)
		case strings.Contains(low, "javascript:"):
			t.Errorf("%s has a javascript: URL", name)
		case inlineHandler.MatchString(body):
			t.Errorf("%s has an inline event handler: %s", name, inlineHandler.FindString(body))
		case styleAttr.MatchString(body):
			t.Errorf("%s has an inline style attribute: %s", name, styleAttr.FindString(body))
		case externalRef.MatchString(body):
			t.Errorf("%s references an external resource: %s", name, externalRef.FindString(body))
		case strings.Contains(low, "<style"):
			t.Errorf("%s has an inline style element", name)
		}
	}
}

func TestStylesheetsAreSelfContained(t *testing.T) {
	h := newHarness(t)
	for _, name := range stylesheets {
		r := h.get("/static/" + name)
		if r.code != http.StatusOK || !strings.HasPrefix(r.header.Get("Content-Type"), "text/css") || len(r.body) < 1000 {
			t.Fatalf("%s = %d %q (%d bytes)", name, r.code, r.header.Get("Content-Type"), len(r.body))
		}
		low := strings.ToLower(r.body)
		if strings.Contains(low, "url(") || strings.Contains(low, "@import") || strings.Contains(low, "expression(") {
			t.Errorf("%s loads or evaluates something: url(, @import or expression( found", name)
		}
	}
	// Only the two stylesheets are served from /static.
	for _, p := range []string{"/static/", "/static/x.css", "/static/../templates/layout.html", "/static/console.css/"} {
		if r := h.get(p); r.code != http.StatusNotFound {
			t.Errorf("GET %s = %d", p, r.code)
		}
	}
}

func TestChartsAndTablesEscapeTheirInputs(t *testing.T) {
	h := newHarness(t)
	xss := `<script>alert(1)</script>`
	h.reg.BridgeAuthentication(xss, 5*time.Millisecond)
	h.reg.BridgeAuthentication("ok", 7*time.Millisecond)
	h.reg.BridgeAuth(false, `"><svg onload=alert(1)>`)
	h.login()
	body := h.get("/activity").body
	if strings.Contains(body, "<script") || strings.Contains(body, "<svg onload") || inlineHandler.MatchString(body) {
		t.Fatal("activity page renders a raw input")
	}
	if !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "&lt;svg onload=alert(1)&gt;") {
		t.Fatal("escaped values missing")
	}
	wellFormed(t, "activity", body)
}

func TestChartHelpers(t *testing.T) {
	if newSparkline("x", []int64{5}) != nil || newBarChart("x", nil) != nil {
		t.Fatal("chart for too little data")
	}
	s := newSparkline("x", []int64{0, 10, 5})
	if !regexp.MustCompile(`^[0-9]+,[0-9]+( [0-9]+,[0-9]+){2}$`).MatchString(s.Points) || s.Points != "4,60 240,4 476,32" {
		t.Fatalf("points = %q", s.Points)
	}
	b := newBarChart("x", []barInput{{"a", 10, ""}, {"b", 0, ""}, {"c", 5, "bad"}})
	if b.Bars[0].W != b.Bars[0].TrackW || b.Bars[1].W != 0 || b.Bars[2].W != b.Bars[0].TrackW/2 {
		t.Fatalf("bars = %+v", b.Bars)
	}
}

func TestBridgePagesOffWithoutBridge(t *testing.T) {
	h := newHarnessLoggedIn(t, options{noDirectory: true})
	for _, p := range []string{"/directory", "/activity", "/keys"} {
		if r := h.get(p); r.code != http.StatusNotFound {
			t.Errorf("%s without a bridge = %d", p, r.code)
		}
	}
	nav := h.get("/").body
	for _, p := range []string{`href="/directory"`, `href="/activity"`, `href="/keys"`} {
		if strings.Contains(nav, p) {
			t.Errorf("navigation links to %s", p)
		}
	}
	for _, p := range []string{"/", "/connection", "/routes", "/checks", "/logs", "/bundle", "/config"} {
		r := h.get(p)
		if r.code != http.StatusOK {
			t.Fatalf("%s = %d", p, r.code)
		}
		wellFormed(t, p, r.body)
	}
}

func TestNavigationMarksTheCurrentPage(t *testing.T) {
	h := newHarnessLoggedIn(t, options{})
	for _, p := range getPages {
		body := h.get(p).body
		if strings.Count(body, `aria-current="page"`) != 1 || !strings.Contains(body, `href="`+p+`" aria-current="page"`) {
			t.Errorf("%s: aria-current not on its own link", p)
		}
		if strings.Count(body, "<h1>") != 1 || !strings.Contains(body, `<main id="main">`) || !strings.Contains(body, `<nav class="sidebar" aria-label="Main">`) {
			t.Errorf("%s: landmarks or heading missing", p)
		}
	}
}

func TestVerdictNamesTheServiceAccountWhenTheBindIsRefused(t *testing.T) {
	h := newHarness(t)
	h.reg.TunnelState(status.TunnelRunning, "", "")
	ready := true
	h.reg.TunnelReadiness(&ready, 2, "")
	h.reg.HeartbeatResult(200, "")
	h.reg.EnableBridge(status.BridgeInfo{}, nil)
	h.reg.BridgeLDAPHealth(false, "bind_failed")
	h.login()
	body := h.get("/").body
	if !strings.Contains(body, "Failing hop: "+status.HopServiceAccount) || !strings.Contains(body, "ldap.bind_dn") {
		t.Fatalf("verdict:\n%s", body)
	}
	if !strings.Contains(h.get("/directory").body, "Refused") {
		t.Fatal("directory page does not show the refused bind")
	}
}

func TestReportedToVerifyXOmitsTheTransportTag(t *testing.T) {
	h := newHarness(t)
	h.login()
	if body := h.get("/routes").body; !strings.Contains(body, "No heartbeat sent yet") {
		t.Fatal("empty state missing before the first report")
	}
	populate(h)
	body := h.get("/routes").body
	for _, want := range []string{"<code>tunnel.connections</code></th><td>4</td>", "<code>bridge.tls_mode</code></th><td>ldaps</td>", "VerifyX's answer"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, p := range getPages {
		b := h.get(p).body
		if strings.Contains(b, "TRANSPORT-TAG") || strings.Contains(b, "_version</code>") || strings.Contains(strings.ToLower(b), "cloudflare") {
			t.Errorf("%s shows the transport version tag or the upstream name", p)
		}
	}
}

func TestRoutesShowScopesAndVPCType(t *testing.T) {
	h := newHarness(t)
	h.routes[0].RequiredGrantScopes = []string{"crm.read", "crm.write"}
	h.routes[0].VpcType = "private"
	h.login()
	body := h.get("/routes").body
	if !strings.Contains(body, "crm.read, crm.write") || !strings.Contains(body, "<td>private</td>") {
		t.Fatalf("scopes or VPC type missing")
	}
}

func TestOverviewShowsRouteEnforcement(t *testing.T) {
	h := newHarness(t)
	h.reg.TunnelState(status.TunnelRunning, "", "")
	ready := true
	h.reg.TunnelReadiness(&ready, 2, "")
	h.reg.HeartbeatResult(200, "")
	h.login()
	if body := h.get("/").body; !strings.Contains(body, "Route enforcement") || !strings.Contains(body, "off: requests reach upstreams") {
		t.Fatalf("proxy off:\n%s", body)
	}

	var list atomic.Pointer[status.RouteProxyList]
	list.Store(&status.RouteProxyList{Allowing: true})
	h.reg.EnableRouteProxy(status.RouteProxyInfo{Listen: "127.0.0.1:7395", MaxAge: 10 * time.Minute}, func() status.RouteProxyList { return *list.Load() })
	h.reg.RouteProxyServing(true)
	h.reg.RouteProxyRequest("forwarded", "")
	if body := h.get("/").body; !strings.Contains(body, "enforcing on 127.0.0.1:7395") || !strings.Contains(body, "1 forwarded") {
		t.Fatalf("enforcing:\n%s", body)
	}

	list.Store(&status.RouteProxyList{Allowing: false, RefusingReason: "stale"})
	body := h.get("/").body
	if !strings.Contains(body, "refusing every request (stale)") || !strings.Contains(body, "Failing hop: "+status.HopRouteProxy) {
		t.Fatalf("refusing all:\n%s", body)
	}
}
