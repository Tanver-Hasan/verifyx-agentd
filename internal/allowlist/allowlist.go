// Package allowlist fetches and stores the connector's declared routes so the
// daemon can enforce the route allow-list locally.
package allowlist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
)

// Route is one declared upstream the connector may reach.
type Route struct {
	RouteName           string   `json:"route_name"`
	Upstream            string   `json:"upstream"`
	Allow               Allow    `json:"allow"`
	RequiredGrantScopes []string `json:"required_grant_scopes"`
	VpcType             string   `json:"vpc_type"`
	// Kind is KindAgent (reached by AI agents through the gateway) or
	// KindFirstParty (reached only by the tenant Worker's own code, such as
	// the directory bridge). A route without a kind, from a control plane
	// that predates it, is an agent route.
	Kind string `json:"kind"`
}

// Route kinds.
const (
	KindAgent      = "agent"
	KindFirstParty = "first_party"
)

// Allow optionally restricts paths and methods on a route.
type Allow struct {
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
}

// Store is a concurrency-safe route allow-list refreshed from the control plane.
type Store struct {
	mu     sync.RWMutex
	routes map[string]Route
	path   string
	// failClosed is the reason the list was emptied to deny every route
	// ("" when the current list came from a valid document or nothing has
	// been synced yet).
	failClosed string
}

// Fail-closed reasons reported by State.
const (
	FailClosedLoadFailed      = "load_failed"
	FailClosedUnauthorized    = "unauthorized"
	FailClosedForbidden       = "forbidden"
	FailClosedNotFound        = "not_found"
	FailClosedInvalidResponse = "invalid_response"
)

// State is a summary of the store for status reporting.
type State struct {
	Count       int
	CountByKind map[string]int
	// FailClosed is true when the list was emptied because the persisted
	// list was unusable or the control plane revoked or invalidated it;
	// FailClosedReason then says which.
	FailClosed       bool
	FailClosedReason string
}

// State returns the current route counts and fail-closed state.
func (s *Store) State() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := State{
		Count:            len(s.routes),
		CountByKind:      map[string]int{KindAgent: 0, KindFirstParty: 0},
		FailClosed:       s.failClosed != "",
		FailClosedReason: s.failClosed,
	}
	for _, r := range s.routes {
		st.CountByKind[r.Kind]++
	}
	return st
}

// StatusError is a non-200 response from the routes endpoint.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d", e.Code) }

// InvalidResponseError is a routes document that could not be parsed or
// validated.
type InvalidResponseError struct{ Err error }

func (e *InvalidResponseError) Error() string { return e.Err.Error() }
func (e *InvalidResponseError) Unwrap() error { return e.Err }

// ErrorKind maps a Fetch error to a short code for status output:
// "http_<status>", "invalid_response", or a transport kind from egress.
func ErrorKind(err error) string {
	var se *StatusError
	var ie *InvalidResponseError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &se):
		return fmt.Sprintf("http_%d", se.Code)
	case errors.As(err, &ie):
		return FailClosedInvalidResponse
	}
	return egress.ErrorKind(err)
}

// NewStore returns a store backed by the given JSON file (may not exist yet).
func NewStore(path string) *Store {
	return &Store{routes: map[string]Route{}, path: path}
}

// Get returns the route declaration for routeName, or false when undeclared.
func (s *Store) Get(routeName string) (Route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.routes[routeName]
	return r, ok
}

// Snapshot returns a copy of all routes (for diagnostics).
func (s *Store) Snapshot() []Route {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Route, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, r)
	}
	return out
}

// Count returns the number of routes currently allowed.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.routes)
}

// Load restores the last persisted allow-list. A missing file leaves the store
// empty (nothing synced yet). A file that cannot be read, parsed, or validated
// empties the store and returns an error: an unusable allow-list denies every
// route rather than allowing any.
func (s *Store) Load() error {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		s.replace(map[string]Route{}, "")
		return nil
	}
	fail := func(err error) error {
		s.replace(map[string]Route{}, FailClosedLoadFailed)
		return fmt.Errorf("routes load: %w", err)
	}
	if err != nil {
		return fail(err)
	}
	var stored map[string]Route
	if err := json.Unmarshal(raw, &stored); err != nil {
		return fail(err)
	}
	routes := make([]Route, 0, len(stored))
	for key, r := range stored {
		if key != r.RouteName {
			return fail(fmt.Errorf("entry %q names route %q", key, r.RouteName))
		}
		routes = append(routes, r)
	}
	next, err := index(routes)
	if err != nil {
		return fail(err)
	}
	s.replace(next, "")
	return nil
}

// Fetch pulls enabled routes from {controlPlane}/connectors/{id}/routes using
// the agent token, then persists them atomically.
//
// Fail closed: a response that cannot be parsed or validated, or a 401/403/404
// (the connector is revoked, deleted, or no longer authorized), empties the
// allow-list. A network error or another non-200 status (5xx, 429) keeps the
// last list the control plane issued, so a control-plane outage does not drop
// routes that are still declared.
func (s *Store) Fetch(ctx context.Context, controlPlane, connectorID, agentToken string) error {
	url := fmt.Sprintf("%s/connectors/%s/routes", trimSlash(controlPlane), connectorID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+agentToken)
	res, err := fetchClient.Do(req)
	if err != nil {
		return fmt.Errorf("routes fetch: %w", err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return s.denyAll(FailClosedUnauthorized, fmt.Errorf("routes fetch: %w", &StatusError{res.StatusCode}))
	case http.StatusForbidden:
		return s.denyAll(FailClosedForbidden, fmt.Errorf("routes fetch: %w", &StatusError{res.StatusCode}))
	case http.StatusNotFound:
		return s.denyAll(FailClosedNotFound, fmt.Errorf("routes fetch: %w", &StatusError{res.StatusCode}))
	default:
		return fmt.Errorf("routes fetch: %w", &StatusError{res.StatusCode})
	}
	invalid := func(err error) error {
		return s.denyAll(FailClosedInvalidResponse, fmt.Errorf("routes parse: %w", &InvalidResponseError{err}))
	}
	var routes []Route
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&routes); err != nil {
		return invalid(err)
	}
	if routes == nil {
		return invalid(errors.New("response is not a list"))
	}
	next, err := index(routes)
	if err != nil {
		return invalid(err)
	}
	s.replace(next, "")
	return s.persist()
}

// fetchClient is the proxy-aware client for the routes endpoint.
var fetchClient = egress.Client(15 * time.Second)

// denyAll empties the allow-list in memory and on disk, records reason, and
// returns cause.
func (s *Store) denyAll(reason string, cause error) error {
	s.replace(map[string]Route{}, reason)
	if err := s.persist(); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func (s *Store) replace(next map[string]Route, failClosed string) {
	s.mu.Lock()
	s.routes = next
	s.failClosed = failClosed
	s.mu.Unlock()
}

// index validates routes and keys them by name. One invalid entry rejects the
// whole document.
func index(routes []Route) (map[string]Route, error) {
	next := make(map[string]Route, len(routes))
	for i, r := range routes {
		if r.RouteName == "" {
			return nil, fmt.Errorf("route %d has no route_name", i)
		}
		if r.Upstream == "" {
			return nil, fmt.Errorf("route %q has no upstream", r.RouteName)
		}
		if _, dup := next[r.RouteName]; dup {
			return nil, fmt.Errorf("route %q is declared twice", r.RouteName)
		}
		switch r.Kind {
		case "":
			r.Kind = KindAgent
		case KindAgent, KindFirstParty:
		default:
			return nil, fmt.Errorf("route %q has unknown kind %q", r.RouteName, r.Kind)
		}
		next[r.RouteName] = r
	}
	return next, nil
}

func (s *Store) persist() error {
	if s.path == "" {
		return nil
	}
	s.mu.RLock()
	payload, err := json.MarshalIndent(s.routes, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
