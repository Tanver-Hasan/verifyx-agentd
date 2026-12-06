package allowlist

import (
	"net"
	"net/http"
	"os"
	"testing"
)

const routesMixed = `[{"route_name":"crm","upstream":"http://10.0.4.12:8080","kind":"agent"},
{"route_name":"dir","upstream":"http://127.0.0.1:7391","kind":"first_party"},
{"route_name":"old","upstream":"http://10.0.4.13:80"}]`

func TestStateCountsByKindAndFailClosedReasons(t *testing.T) {
	s, srv, status, body, path := newFixture(t, routesMixed)
	if st := s.State(); st.Count != 0 || st.FailClosed {
		t.Fatalf("fresh store = %+v", st)
	}
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	st := s.State()
	if st.Count != 3 || st.CountByKind[KindAgent] != 2 || st.CountByKind[KindFirstParty] != 1 || st.FailClosed {
		t.Fatalf("state = %+v", st)
	}

	// A 5xx keeps the list and is not fail closed.
	status.Store(http.StatusBadGateway)
	err := fetch(s, srv)
	if ErrorKind(err) != "http_502" {
		t.Fatalf("kind = %q (%v)", ErrorKind(err), err)
	}
	if st := s.State(); st.Count != 3 || st.FailClosed {
		t.Fatalf("after 502 = %+v", st)
	}

	for code, reason := range map[int32]string{
		http.StatusUnauthorized: FailClosedUnauthorized,
		http.StatusForbidden:    FailClosedForbidden,
		http.StatusNotFound:     FailClosedNotFound,
	} {
		status.Store(http.StatusOK)
		body.Store(routesMixed)
		if err := fetch(s, srv); err != nil {
			t.Fatal(err)
		}
		status.Store(code)
		err := fetch(s, srv)
		if ErrorKind(err) == "" {
			t.Fatalf("%d: no error kind", code)
		}
		if st := s.State(); st.Count != 0 || !st.FailClosed || st.FailClosedReason != reason {
			t.Fatalf("%d: state = %+v", code, st)
		}
	}

	status.Store(http.StatusOK)
	body.Store(`{"not":"a list"}`)
	err = fetch(s, srv)
	if ErrorKind(err) != FailClosedInvalidResponse {
		t.Fatalf("kind = %q", ErrorKind(err))
	}
	if st := s.State(); !st.FailClosed || st.FailClosedReason != FailClosedInvalidResponse {
		t.Fatalf("state = %+v", st)
	}

	// A valid document clears the fail-closed state, even an empty list.
	body.Store(`[]`)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	if st := s.State(); st.FailClosed || st.Count != 0 {
		t.Fatalf("state = %+v", st)
	}

	// An unreadable persisted list is fail closed with load_failed.
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err == nil {
		t.Fatal("broken file loaded")
	}
	if st := s.State(); !st.FailClosed || st.FailClosedReason != FailClosedLoadFailed {
		t.Fatalf("state = %+v", st)
	}
}

func TestErrorKindForNetworkFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	s := NewStore("")
	err = s.Fetch(t.Context(), "http://"+addr, "con_1", "agt_test")
	if got := ErrorKind(err); got != "connect_failed" {
		t.Fatalf("kind = %q (%v)", got, err)
	}
	if ErrorKind(nil) != "" {
		t.Fatal("nil error has a kind")
	}
}

// TestRevocationSurvivesRestart: after the control plane revokes or
// invalidates the list, a new store loading the same file is still fail
// closed with the same reason and no sync time, until a successful Fetch.
func TestRevocationSurvivesRestart(t *testing.T) {
	cases := map[string]struct {
		status int32
		body   string
		reason string
	}{
		"401":     {status: http.StatusUnauthorized, reason: FailClosedUnauthorized},
		"403":     {status: http.StatusForbidden, reason: FailClosedForbidden},
		"404":     {status: http.StatusNotFound, reason: FailClosedNotFound},
		"invalid": {status: http.StatusOK, body: `{"not":"a list"}`, reason: FailClosedInvalidResponse},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s, srv, status, body, path := newFixture(t, routesMixed)
			if err := fetch(s, srv); err != nil {
				t.Fatal(err)
			}
			status.Store(c.status)
			if c.body != "" {
				body.Store(c.body)
			}
			if err := fetch(s, srv); err == nil {
				t.Fatal("revocation not reported")
			}

			restarted := NewStore(path)
			if err := restarted.Load(); err != nil {
				t.Fatalf("load: %v", err)
			}
			v := restarted.Current()
			if len(v.Routes) != 0 || v.FailClosedReason != c.reason || !v.SyncedAt.IsZero() {
				t.Fatalf("after restart = %+v", v)
			}
			if st := restarted.State(); !st.FailClosed || st.FailClosedReason != c.reason {
				t.Fatalf("state after restart = %+v", st)
			}

			// A network error does not clear it.
			srv.Close()
			if err := fetch(restarted, srv); err == nil {
				t.Fatal("fetch from a closed server succeeded")
			}
			if again := NewStore(path); again.Load() != nil || again.Current().FailClosedReason != c.reason {
				t.Fatalf("after network error = %+v", again.Current())
			}
		})
	}
}

func TestSuccessfulFetchClearsPersistedFailClosed(t *testing.T) {
	s, srv, status, _, path := newFixture(t, routesMixed)
	status.Store(http.StatusUnauthorized)
	_ = fetch(s, srv)
	if _, err := os.Stat(FailClosedPath(path)); err != nil {
		t.Fatalf("marker: %v", err)
	}
	status.Store(http.StatusOK)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(FailClosedPath(path)); !os.IsNotExist(err) {
		t.Fatalf("marker left after a successful sync: %v", err)
	}
	restarted := NewStore(path)
	if err := restarted.Load(); err != nil {
		t.Fatal(err)
	}
	if v := restarted.Current(); len(v.Routes) != 3 || v.FailClosedReason != "" || v.SyncedAt.IsZero() {
		t.Fatalf("after restart = %+v", v)
	}
}

func TestUnknownFailClosedMarkerIsLoadFailed(t *testing.T) {
	s, srv, _, _, path := newFixture(t, routesMixed)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(FailClosedPath(path), []byte("something else"), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := NewStore(path)
	_ = restarted.Load()
	if v := restarted.Current(); len(v.Routes) != 0 || v.FailClosedReason != FailClosedLoadFailed || !v.SyncedAt.IsZero() {
		t.Fatalf("after restart = %+v", v)
	}
}
