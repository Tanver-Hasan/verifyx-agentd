package console

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// The console's only assets: its templates and two stylesheets, the design
// system's prebuilt standalone sheet (third-party, see THIRD_PARTY_NOTICES)
// and the console's own layer on top of it.
//
//go:embed templates/*.html static/console.css static/kumo-standalone.css
var assets embed.FS

// stylesheets are served at /static/<name>, in this order on every page.
var stylesheets = []string{"kumo-standalone.css", "console.css"}

var pageNames = []string{"login", "message", "overview", "connection", "directory", "activity", "routes", "keys",
	"checks", "logs", "bundle", "config"}

func at(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func when(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	return at(*t)
}

var funcs = template.FuncMap{
	"when":     when,
	"at":       at,
	"duration": func(d time.Duration) string { return d.Round(time.Millisecond).String() },
	"ms":       func(n int64) string { return (time.Duration(n) * time.Millisecond).String() },
	"uptime":   func(sec int64) string { return (time.Duration(sec) * time.Second).String() },
	"seconds":  func(sec int) string { return (time.Duration(sec) * time.Second).String() },
	"join":     strings.Join,
	"stateClass": func(state string) string {
		switch state {
		case status.OverallOK:
			return "ok"
		case status.OverallDown, "fail", "bad":
			return "bad"
		case "off", "skipped", "unknown":
			return "off"
		default:
			return "warn"
		}
	},
	"stateSymbol": func(state string) string {
		switch state {
		case status.OverallOK:
			return "✓"
		case status.OverallDown, "fail", "bad":
			return "✕"
		case "skipped", "unknown", "off":
			return "–"
		default:
			return "!"
		}
	},
	"explain": status.Explain,
	"deref":   func(b *bool) bool { return b != nil && *b },
	"yesno": func(b *bool, unknown string) string {
		if b == nil {
			return unknown
		}
		if *b {
			return "yes"
		}
		return "no"
	},
	"intp": func(p *int, unknown string) string {
		if p == nil {
			return unknown
		}
		return strconv.Itoa(*p)
	},
	"plural": func(n int, one, many string) string {
		if n == 1 {
			return one
		}
		return many
	},
}

func parsePages() (map[string]*template.Template, error) {
	pages := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("console: template %s: %w", name, err)
		}
		pages[name] = t
	}
	return pages, nil
}

// navItem is one entry of the sidebar.
type navItem struct {
	Key, Href, Label string
}

type navGroup struct {
	ID, Label string
	Items     []navItem
}

// navigation is the sidebar in screen order. Items that need the directory
// bridge are left out when it is off.
func navigation(bridgeOn bool) []navGroup {
	monitor := []navItem{{"overview", "/", "Overview"}, {"connection", "/connection", "Connection"}}
	vx := []navItem{{"routes", "/routes", "Synced from VerifyX"}}
	if bridgeOn {
		monitor = append(monitor, navItem{"directory", "/directory", "Directory"}, navItem{"activity", "/activity", "Sign-in activity"})
		vx = append(vx, navItem{"keys", "/keys", "Keys"})
	}
	return []navGroup{
		{"nav-monitor", "Monitor", monitor},
		{"nav-verifyx", "VerifyX", vx},
		{"nav-troubleshoot", "Troubleshoot", []navItem{{"checks", "/checks", "Diagnostics"}, {"logs", "/logs", "Events"}, {"bundle", "/bundle", "Support"}}},
		{"nav-settings", "Settings", []navItem{{"config", "/config", "Configuration"}}},
	}
}

// pageData is what every page template receives.
type pageData struct {
	Title       string
	Lede        string
	Nav         string
	NavGroups   []navGroup
	Stylesheets []string
	Authed      bool
	CSRF        string
	Connector   string
	Overall     status.Overall
	Directory   bool
	Refresh     int
	Notice      string
	NoticeBad   bool
	Body        any
}

// ledes are the one-line descriptions under each page title.
var ledes = map[string]string{
	"overview":   "Whether VerifyX can reach your directory through this agent, and where to look when it cannot.",
	"connection": "The connector transport, the heartbeat to the VerifyX control plane, and the outbound path each one takes.",
	"directory":  "The directory server the bridge uses, its certificate, the service account and the lockout policy in force.",
	"activity":   "Credential checks and request authorisation since the agent started. Counts only: no user is named here.",
	"routes":     "What this agent received from VerifyX, what it reports back, and which settings live where.",
	"keys":       "The key VerifyX uses to encrypt passwords for this agent, and the keys VerifyX signs its requests with.",
	"checks":     "Run the same checks as \"verifyx-agentd doctor\" and read what to do about each result.",
	"logs":       "Recent agent events, newest first. Only a fixed set of fields is kept.",
	"bundle":     "Download a redacted support bundle to attach to a support request, and get this agent's exact sign-in command.",
	"config":     "The configuration in force on this host. Read-only: change it in the files on the host, then restart the agent.",
}

func (s *Server) basePage(sess *session, title, nav string) pageData {
	p := pageData{Title: title, Nav: nav, Lede: ledes[nav], Directory: s.deps.Directory != nil, Stylesheets: stylesheets}
	if sess != nil {
		snap := s.deps.Status.Snapshot()
		p.Authed = true
		p.CSRF = s.sessionCSRF(sess)
		p.Connector = snap.Agent.ConnectorID
		p.Overall = snap.Overall
		p.NavGroups = navigation(p.Directory)
	}
	return p
}

// render executes a page into a buffer first, so a template error never
// leaves a half-written page.
func (s *Server) render(w http.ResponseWriter, code int, page string, data pageData) {
	var buf bytes.Buffer
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("console render failed", "event", "agentd_console_render_failed", "kind", page)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("The page could not be shown. Check the agent log.\n"))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

type messageView struct {
	Heading string
	Detail  string
}

func (s *Server) renderMessage(w http.ResponseWriter, _ *http.Request, sess *session, code int, title, detail string) {
	p := s.basePage(sess, title, "")
	p.Body = messageView{Heading: title, Detail: detail}
	s.render(w, code, "message", p)
}
