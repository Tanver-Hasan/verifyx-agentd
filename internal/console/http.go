package console

import (
	"crypto/subtle"
	"errors"
	"mime"
	"net/http"
	"net/url"
)

// securityHeaders are set on every response, errors included.
var securityHeaders = map[string]string{
	"Content-Security-Policy":      "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
	"X-Frame-Options":              "DENY",
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "no-referrer",
	"Cache-Control":                "no-store",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Cross-Origin-Opener-Policy":   "same-origin",
}

// auth says what a route needs.
type auth int

const (
	authNone    auth = iota // static assets and the sign-in page
	authSession             // a live session; non-GET also needs the CSRF token
	authLogin               // POST /login: the sign-in form's own token
)

type route struct {
	auth    auth
	handler func(*Server, http.ResponseWriter, *http.Request, *session)
}

// routes maps path -> method -> route. Anything else is 404 (unknown path)
// or 405 (known path, other method).
var routes = map[string]map[string]route{
	"/static/console.css":         {http.MethodGet: {authNone, (*Server).handleCSS}},
	"/static/kumo-standalone.css": {http.MethodGet: {authNone, (*Server).handleCSS}},
	"/login": {
		http.MethodGet:  {authNone, (*Server).handleLoginPage},
		http.MethodPost: {authLogin, (*Server).handleLogin},
	},
	"/logout":                {http.MethodPost: {authSession, (*Server).handleLogout}},
	"/":                      {http.MethodGet: {authSession, (*Server).handleOverview}},
	"/connection":            {http.MethodGet: {authSession, (*Server).handleConnectionPage}},
	"/activity":              {http.MethodGet: {authSession, (*Server).handleActivityPage}},
	"/keys":                  {http.MethodGet: {authSession, (*Server).handleKeysPage}},
	"/checks":                {http.MethodGet: {authSession, (*Server).handleChecksPage}},
	"/checks/run":            {http.MethodPost: {authSession, (*Server).handleChecksRun}},
	"/routes":                {http.MethodGet: {authSession, (*Server).handleRoutesPage}},
	"/routes/sync":           {http.MethodPost: {authSession, (*Server).handleRoutesSync}},
	"/directory":             {http.MethodGet: {authSession, (*Server).handleDirectoryPage}},
	"/directory/test":        {http.MethodPost: {authSession, (*Server).handleDirectoryTest}},
	"/directory/lookup":      {http.MethodPost: {authSession, (*Server).handleDirectoryLookup}},
	"/directory/certificate": {http.MethodPost: {authSession, (*Server).handleDirectoryCertificate}},
	"/config":                {http.MethodGet: {authSession, (*Server).handleConfigPage}},
	"/logs":                  {http.MethodGet: {authSession, (*Server).handleLogsPage}},
	"/bundle": {
		http.MethodGet:  {authSession, (*Server).handleBundlePage},
		http.MethodPost: {authSession, (*Server).handleBundleDownload},
	},
}

// ServeHTTP applies the checks every request gets, in order: security
// headers, Host, path, method, then (for non-GET) body, origin and token,
// then the session.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	if !s.hostOK(r.Host) {
		s.reject(w, http.StatusForbidden, "host", "This address is not allowed",
			"Open the console at the address printed by \"verifyx-agentd console url\".")
		return
	}
	methods, ok := routes[r.URL.Path]
	if !ok {
		s.renderMessage(w, r, nil, http.StatusNotFound, "Page not found", "There is no page at this address. Use the menu to go to a console page.")
		return
	}
	rt, ok := methods[r.Method]
	if !ok {
		allow := ""
		for m := range methods {
			if allow != "" {
				allow += ", "
			}
			allow += m
		}
		w.Header().Set("Allow", allow)
		s.renderMessage(w, r, nil, http.StatusMethodNotAllowed, "Method not allowed", "This page does not accept that kind of request.")
		return
	}
	if r.Method != http.MethodGet {
		if code, err := parseForm(w, r); err != nil {
			s.reject(w, code, "body", "The request could not be read", "Submit the form from the console page again.")
			return
		}
		if !checkOrigin(r) {
			s.reject(w, http.StatusForbidden, "origin", "Request refused",
				"Only forms on this console's own pages can make changes. Open the console address directly and try again.")
			return
		}
	}
	switch rt.auth {
	case authNone:
		rt.handler(s, w, r, nil)
	case authLogin:
		if !s.loginTokenOK(r) {
			s.reject(w, http.StatusForbidden, "csrf", "The sign-in form expired",
				"Reload the sign-in page and enter the code again.")
			return
		}
		rt.handler(s, w, r, nil)
	case authSession:
		sess, _, presented := s.sessionFor(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				target := "/login"
				if presented {
					target = "/login?m=expired"
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			s.reject(w, http.StatusForbidden, "session", "Your session has ended",
				"Sign in again with a new code from \"verifyx-agentd console url\".")
			return
		}
		if r.Method != http.MethodGet && !tokenMatches(r.PostForm["csrf"], s.sessionCSRF(sess)) {
			s.reject(w, http.StatusForbidden, "csrf", "Request refused",
				"The form was missing its security token or it did not match. Reload the page and try again.")
			return
		}
		rt.handler(s, w, r, sess)
	}
}

// parseForm reads a capped application/x-www-form-urlencoded body. Any other
// content type, an oversized body or a malformed one is an error.
func parseForm(w http.ResponseWriter, r *http.Request) (int, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return http.StatusUnsupportedMediaType, errors.New("content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return http.StatusRequestEntityTooLarge, err
		}
		return http.StatusBadRequest, err
	}
	return 0, nil
}

// checkOrigin is the same-origin rule for every non-GET request:
//
//	Sec-Fetch-Site  Origin                          decision
//	same-origin     absent, "null" or http://<Host> allow
//	same-origin     any other origin                refuse
//	none            absent, "null" or http://<Host> allow (user-initiated)
//	none            any other origin                refuse
//	same-site       any                       refuse (another localhost port is same-site)
//	cross-site      any                       refuse
//	any other value any                       refuse
//	absent          http://<Host>             allow
//	absent          "null" or anything else   refuse
//	absent          absent                    allow (a legacy browser or the CLI;
//	                                          the synchronizer token still applies)
//
// Sec-Fetch-Site is set by the browser and cannot be set by page script, so
// when present it is authoritative. Chromium sends "Origin: null" on a
// same-origin form POST from a page served with Referrer-Policy:
// no-referrer, which every console page is; "null" is therefore accepted
// only together with Sec-Fetch-Site same-origin or none, never on its own.
func checkOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	self := len(origins) == 0 || origins[0] == "http://"+r.Host
	sites := r.Header.Values("Sec-Fetch-Site")
	switch {
	case len(sites) > 1:
		return false
	case len(sites) == 0:
		return self
	}
	switch sites[0] {
	case "same-origin", "none":
		return self || origins[0] == "null"
	default:
		return false
	}
}

func tokenMatches(values []string, want string) bool {
	if len(values) != 1 || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(values[0]), []byte(want)) == 1
}

func (s *Server) loginCookieName() string { return s.cookieName + "_login" }

// loginTokenOK is the sign-in form's double-submit check: the hidden field
// must equal the short-lived cookie set with the form.
func (s *Server) loginTokenOK(r *http.Request) bool {
	c, err := r.Cookie(s.loginCookieName())
	if err != nil || len(c.Value) != 64 {
		return false
	}
	return tokenMatches(r.PostForm["login_token"], c.Value)
}

func (s *Server) reject(w http.ResponseWriter, code int, reason, title, detail string) {
	s.log.Warn("console request refused", "event", "agentd_console_request_refused", "reason", reason, "status", code)
	s.renderMessage(w, nil, nil, code, title, detail)
}

func (s *Server) setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		// No Secure flag: the console is plain HTTP on loopback, where a
		// Secure cookie would never be sent back.
	})
}

// seeOther redirects to a fixed local path with an optional fixed query.
func seeOther(w http.ResponseWriter, r *http.Request, path string, q url.Values) {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}
