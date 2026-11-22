package allowlist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const routesA = `[{"route_name":"crm","upstream":"http://10.0.4.12:8080","allow":{},"required_grant_scopes":["crm.read"],"vpc_type":"http"}]`
const routesAB = `[{"route_name":"crm","upstream":"http://10.0.4.12:8080","allow":{},"required_grant_scopes":["crm.read"],"vpc_type":"http"},
{"route_name":"billing","upstream":"http://10.0.4.13:8443","allow":{"methods":["GET"]},"required_grant_scopes":[],"vpc_type":"http"}]`

// controlPlane serves the body/status stored in the pointers, so a test can
// change the allow-list between fetches like the control plane does.
func controlPlane(t *testing.T, status *atomic.Int32, body *atomic.Value) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connectors/con_1/routes" || r.Header.Get("Authorization") != "Bearer agt_test" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newFixture(t *testing.T, initial string) (*Store, *httptest.Server, *atomic.Int32, *atomic.Value, string) {
	t.Helper()
	var status atomic.Int32
	status.Store(http.StatusOK)
	var body atomic.Value
	body.Store(initial)
	srv := controlPlane(t, &status, &body)
	path := filepath.Join(t.TempDir(), "routes.json")
	return NewStore(path), srv, &status, &body, path
}

func fetch(s *Store, srv *httptest.Server) error {
	return s.Fetch(context.Background(), srv.URL, "con_1", "agt_test")
}

func TestUndeclaredRouteIsDenied(t *testing.T) {
	s, srv, _, _, _ := newFixture(t, routesA)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if _, ok := s.Get("crm"); !ok {
		t.Fatal("declared route crm should be allowed")
	}
	if _, ok := s.Get("payroll"); ok {
		t.Fatal("undeclared route payroll must be denied")
	}
}

func TestRouteRemovedWhileRunningIsDenied(t *testing.T) {
	s, srv, _, body, path := newFixture(t, routesAB)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if _, ok := s.Get("billing"); !ok {
		t.Fatal("billing should be allowed before removal")
	}
	body.Store(routesA)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("refetch: %v", err)
	}
	if _, ok := s.Get("billing"); ok {
		t.Fatal("billing must be denied after the control plane removed it")
	}
	if s.Count() != 1 {
		t.Fatalf("count = %d, want 1", s.Count())
	}
	// The persisted copy must not resurrect the removed route on restart.
	reloaded := NewStore(path)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, ok := reloaded.Get("billing"); ok {
		t.Fatal("removed route must not come back from routes.json")
	}
}

func TestMalformedResponseDeniesAll(t *testing.T) {
	s, srv, _, body, _ := newFixture(t, routesA)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	body.Store(`{"not":"a list"`)
	if err := fetch(s, srv); err == nil {
		t.Fatal("expected parse error")
	}
	if _, ok := s.Get("crm"); ok {
		t.Fatal("unparseable allow-list must fail closed")
	}
}

func TestInvalidEntryDeniesAll(t *testing.T) {
	for name, doc := range map[string]string{
		"missing upstream":   `[{"route_name":"crm","upstream":""}]`,
		"missing route_name": `[{"route_name":"","upstream":"http://10.0.4.12:8080"}]`,
		"duplicate name":     `[{"route_name":"crm","upstream":"http://a:1"},{"route_name":"crm","upstream":"http://b:2"}]`,
		"null document":      `null`,
	} {
		t.Run(name, func(t *testing.T) {
			s, srv, _, body, _ := newFixture(t, routesA)
			if err := fetch(s, srv); err != nil {
				t.Fatalf("fetch: %v", err)
			}
			body.Store(doc)
			if err := fetch(s, srv); err == nil {
				t.Fatal("expected validation error")
			}
			if s.Count() != 0 {
				t.Fatalf("count = %d, want 0 after invalid document", s.Count())
			}
		})
	}
}

func TestEmptyListIsValidAndDeniesAll(t *testing.T) {
	s, srv, _, body, _ := newFixture(t, routesA)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	body.Store(`[]`)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("empty list should be accepted: %v", err)
	}
	if s.Count() != 0 {
		t.Fatalf("count = %d, want 0", s.Count())
	}
}

func TestAuthRejectionDeniesAll(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		s, srv, status, _, _ := newFixture(t, routesA)
		if err := fetch(s, srv); err != nil {
			t.Fatalf("fetch: %v", err)
		}
		status.Store(int32(code))
		if err := fetch(s, srv); err == nil {
			t.Fatalf("HTTP %d: expected error", code)
		}
		if s.Count() != 0 {
			t.Fatalf("HTTP %d: connector no longer authorized, allow-list must be cleared", code)
		}
	}
}

func TestTransientFailureKeepsLastKnownList(t *testing.T) {
	s, srv, status, _, _ := newFixture(t, routesA)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	if err := fetch(s, srv); err == nil {
		t.Fatal("expected error on 503")
	}
	if _, ok := s.Get("crm"); !ok {
		t.Fatal("a transient control-plane outage keeps the last list the control plane issued")
	}
}

func TestLoadMissingFileStartsEmpty(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "routes.json"))
	if err := s.Load(); err != nil {
		t.Fatalf("missing file is not an error: %v", err)
	}
	if s.Count() != 0 {
		t.Fatal("no routes before the first sync")
	}
}

func TestLoadCorruptFileDeniesAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	if err := os.WriteFile(path, []byte(`{"crm": {"route_name":"crm"`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(path)
	if err := s.Load(); err == nil {
		t.Fatal("expected error for corrupt routes.json")
	}
	if s.Count() != 0 {
		t.Fatal("corrupt routes.json must fail closed")
	}
}

func TestLoadRejectsKeyNameMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	doc := `{"crm":{"route_name":"payroll","upstream":"http://10.0.0.1:80"}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(path)
	if err := s.Load(); err == nil {
		t.Fatal("expected error for mismatched key")
	}
	if _, ok := s.Get("crm"); ok {
		t.Fatal("tampered routes.json must fail closed")
	}
}

func TestRouteKindIsKeptPersistedAndReloaded(t *testing.T) {
	doc := `[{"route_name":"crm","upstream":"http://10.0.4.12:8080","kind":"agent"},
{"route_name":"directory","upstream":"http://127.0.0.1:7391","kind":"first_party"},
{"route_name":"legacy","upstream":"http://10.0.4.14:80"}]`
	s, srv, _, _, path := newFixture(t, doc)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	want := map[string]string{"crm": KindAgent, "directory": KindFirstParty, "legacy": KindAgent}
	check := func(st *Store, label string) {
		t.Helper()
		for name, kind := range want {
			r, ok := st.Get(name)
			if !ok || r.Kind != kind {
				t.Fatalf("%s: route %s kind = %q (found %v), want %q", label, name, r.Kind, ok, kind)
			}
		}
	}
	check(s, "after fetch")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"kind": "first_party"`) {
		t.Fatalf("kind not persisted: %s", raw)
	}
	reloaded := NewStore(path)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	check(reloaded, "after reload")
}

func TestUnknownRouteKindDeniesAll(t *testing.T) {
	s, srv, _, body, _ := newFixture(t, routesA)
	if err := fetch(s, srv); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	body.Store(`[{"route_name":"crm","upstream":"http://10.0.4.12:8080","kind":"agent"},
{"route_name":"x","upstream":"http://10.0.4.13:80","kind":"superuser"}]`)
	if err := fetch(s, srv); err == nil {
		t.Fatal("expected validation error for unknown kind")
	}
	if s.Count() != 0 {
		t.Fatalf("count = %d, want 0 after a document with an unknown kind", s.Count())
	}
}

func TestLoadRejectsUnknownKind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	doc := `{"crm":{"route_name":"crm","upstream":"http://10.0.0.1:80","kind":"other"}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(path)
	if err := s.Load(); err == nil || s.Count() != 0 {
		t.Fatal("stored route with an unknown kind must fail closed")
	}
}
