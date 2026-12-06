// Package allowlist fetches and stores the connector's declared routes so the
// daemon can enforce the route allow-list locally (package routeproxy).
//
// Freshness: the store remembers when the control plane last confirmed the
// list in force (View.SyncedAt): every successful Fetch, or, after a restart,
// the modification time of the persisted file, which every successful Fetch
// rewrites. A network error, 5xx or 429 keeps the last list but does not
// confirm it, so a consumer that enforces a maximum age (the route proxy,
// 10 minutes by default) refuses everything once the control plane has been
// unreachable for longer than that.
//
// A list emptied to fail closed (a revocation or an invalid document)
// stays that way across a restart: the reason is persisted in the marker
// file FailClosedPath, which only a successful Fetch removes.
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
	// syncedAt is when the control plane last confirmed the list in force
	// (zero: never, or unknown).
	syncedAt time.Time
	// version counts replacements of the list, so a consumer can cache
	// what it derives from one View.
	version uint64
	now     func() time.Time
	// writeMarker writes the fail-closed marker (writeFailClosed; replaced
	// in tests to make it fail).
	writeMarker func(reason string) error
}

// View is the list in force at one moment, for enforcement.
type View struct {
	Routes []Route
	// SyncedAt is when the control plane last confirmed this list; zero
	// when it never has (nothing synced or loaded yet, or the persisted
	// file's time is unusable).
	SyncedAt time.Time
	// FailClosedReason is set when the list was emptied to deny every
	// route (see State).
	FailClosedReason string
	// Version changes whenever the list is replaced.
	Version uint64
}

// Current returns the routes in force with their freshness, read together.
func (s *Store) Current() View {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := View{Routes: make([]Route, 0, len(s.routes)), SyncedAt: s.syncedAt, FailClosedReason: s.failClosed, Version: s.version}
	for _, r := range s.routes {
		v.Routes = append(v.Routes, r)
	}
	return v
}

// maxFutureMTime is how far in the future a persisted file's modification
// time may be before Load treats the list's age as unknown.
const maxFutureMTime = time.Minute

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
	// SyncedAt is View.SyncedAt.
	SyncedAt time.Time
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
		SyncedAt:         s.syncedAt,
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
	s := &Store{routes: map[string]Route{}, path: path, now: time.Now}
	s.writeMarker = s.writeFailClosed
	return s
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
// route rather than allowing any. The list's SyncedAt is the file's
// modification time; it is zero when that is more than a minute in the
// future, and for an empty list, which allows nothing and is not taken as
// a confirmation (denyAll leaves one when the marker cannot be written).
//
// When the list was last emptied to fail closed (a revocation or an invalid
// document; the marker file FailClosedPath), Load restores that state: no
// routes, the recorded reason and no SyncedAt, so a restart does not make a
// revoked list look confirmed. Only a successful Fetch removes the marker.
func (s *Store) Load() error {
	fail := func(err error) error {
		s.replace(map[string]Route{}, FailClosedLoadFailed, time.Time{})
		return fmt.Errorf("routes load: %w", err)
	}
	if reason, err := s.readFailClosed(); err != nil {
		return fail(err)
	} else if reason != "" {
		s.replace(map[string]Route{}, reason, time.Time{})
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		s.replace(map[string]Route{}, "", time.Time{})
		return nil
	}
	if err != nil {
		return fail(err)
	}
	var synced time.Time
	if info, err := os.Stat(s.path); err == nil && !info.ModTime().After(s.now().Add(maxFutureMTime)) {
		synced = info.ModTime()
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
	if len(next) == 0 {
		// An empty list is not a confirmation: it is also what denyAll
		// leaves when the marker could not be written. It allows nothing
		// either way; only its age is unknown.
		synced = time.Time{}
	}
	s.replace(next, "", synced)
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
	s.replace(next, "", s.now())
	// The routes first, then the marker: a crash in between leaves the
	// marker, so the next start still denies everything until a sync.
	if err := s.persist(); err != nil {
		return err
	}
	return s.clearFailClosed()
}

// fetchClient is the proxy-aware client for the routes endpoint.
var fetchClient = egress.Client(15 * time.Second)

// denyAll empties the allow-list in memory and on disk, records reason (in
// memory and in the fail-closed marker, so a restart keeps it), and returns
// cause. The marker is written before the routes file is emptied.
func (s *Store) denyAll(reason string, cause error) error {
	s.replace(map[string]Route{}, reason, time.Time{})
	errs := []error{cause}
	if err := s.writeMarker(reason); err != nil {
		errs = append(errs, &PersistError{Step: PersistStepMarker, Err: err})
	}
	// The routes file is emptied whether or not the marker was written: a
	// revoked list never stays on disk. Without the marker, Load reads the
	// empty list as unconfirmed, so a restart still allows nothing.
	if err := s.persist(); err != nil {
		errs = append(errs, &PersistError{Step: PersistStepRoutes, Err: err})
		if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, &PersistError{Step: PersistStepRemove, Err: err})
		}
	}
	return errors.Join(errs...)
}

// PersistError is a failure to record a fail-closed list on disk (joined
// to the error denyAll returns). Step says which write failed.
type PersistError struct {
	Step string
	Err  error
}

func (e *PersistError) Error() string { return "routes persist (" + e.Step + "): " + e.Err.Error() }
func (e *PersistError) Unwrap() error { return e.Err }

// PersistError steps.
const (
	PersistStepMarker = "fail_closed_marker"
	PersistStepRoutes = "routes_file"
	PersistStepRemove = "routes_file_remove"
)

func (s *Store) replace(next map[string]Route, failClosed string, syncedAt time.Time) {
	s.mu.Lock()
	s.routes = next
	s.failClosed = failClosed
	s.syncedAt = syncedAt
	s.version++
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

// FailClosedPath is the marker file beside the routes file that records why
// the list was emptied to fail closed (one reason code, no newline). It
// exists from denyAll until the next successful Fetch.
func FailClosedPath(routesPath string) string { return routesPath + ".fail-closed" }

// persistedFailClosed are the reasons denyAll records; any other marker
// content is read as load_failed.
var persistedFailClosed = map[string]bool{
	FailClosedUnauthorized: true, FailClosedForbidden: true, FailClosedNotFound: true, FailClosedInvalidResponse: true,
}

// readFailClosed returns the recorded fail-closed reason, "" when there is
// no marker.
func (s *Store) readFailClosed() (string, error) {
	if s.path == "" {
		return "", nil
	}
	raw, err := os.ReadFile(FailClosedPath(s.path))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	}
	if reason := string(raw); persistedFailClosed[reason] {
		return reason, nil
	}
	return FailClosedLoadFailed, nil
}

func (s *Store) writeFailClosed(reason string) error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	marker := FailClosedPath(s.path)
	tmp := marker + ".tmp"
	if err := os.WriteFile(tmp, []byte(reason), 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, marker); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Store) clearFailClosed() error {
	if s.path == "" {
		return nil
	}
	if err := os.Remove(FailClosedPath(s.path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
