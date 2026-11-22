package console

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

//go:embed templates/*.html static/console.css
var assets embed.FS

var pageNames = []string{"login", "message", "overview", "checks", "routes", "directory", "config", "logs", "bundle"}

var funcs = template.FuncMap{
	"when": func(t *time.Time) string {
		if t == nil || t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"at": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"duration": func(d time.Duration) string { return d.Round(time.Millisecond).String() },
	"ms":       func(n int64) string { return (time.Duration(n) * time.Millisecond).String() },
	"uptime":   func(sec int64) string { return (time.Duration(sec) * time.Second).String() },
	"join":     strings.Join,
	"stateClass": func(state string) string {
		switch state {
		case status.OverallOK:
			return "ok"
		case status.OverallDown, "fail":
			return "bad"
		case "off", "skipped":
			return "off"
		default:
			return "warn"
		}
	},
	"stateSymbol": func(state string) string {
		switch state {
		case status.OverallOK:
			return "✓"
		case status.OverallDown, "fail":
			return "✕"
		case "skipped", "unknown", "off":
			return "–"
		default:
			return "!"
		}
	},
	"explain": status.Explain,
	"deref":   func(b *bool) bool { return b != nil && *b },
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

// pageData is what every page template receives.
type pageData struct {
	Title     string
	Nav       string
	Authed    bool
	CSRF      string
	Connector string
	Overall   status.Overall
	Directory bool
	Refresh   int
	Notice    string
	NoticeBad bool
	Body      any
}

func (s *Server) basePage(sess *session, title, nav string) pageData {
	p := pageData{Title: title, Nav: nav, Directory: s.deps.Directory != nil}
	if sess != nil {
		snap := s.deps.Status.Snapshot()
		p.Authed = true
		p.CSRF = s.sessionCSRF(sess)
		p.Connector = snap.Agent.ConnectorID
		p.Overall = snap.Overall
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
