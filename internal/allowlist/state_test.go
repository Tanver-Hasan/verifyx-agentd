package allowlist

import (
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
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

// TestRevocationWithoutMarkerStillEmptiesTheFile: when the fail-closed
// marker cannot be written, the routes file is still emptied, so a restart
// with no marker allows nothing and does not count the list as confirmed.
func TestRevocationWithoutMarkerStillEmptiesTheFile(t *testing.T) {
	s, srv, status, _, path := newFixture(t, routesMixed)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	s.writeMarker = func(string) error { return errors.New("disk full") }
	status.Store(http.StatusUnauthorized)
	err := fetch(s, srv)
	var pe *PersistError
	if !errors.As(err, &pe) || pe.Step != PersistStepMarker || ErrorKind(err) != "http_401" {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(FailClosedPath(path)); !os.IsNotExist(err) {
		t.Fatalf("marker: %v", err)
	}
	restarted := NewStore(path)
	if err := restarted.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if v := restarted.Current(); len(v.Routes) != 0 || !v.SyncedAt.IsZero() {
		t.Fatalf("after restart = %+v", v)
	}
}

// TestRevocationWithUnwritableMarkerPath: the marker path is a directory,
// so the marker rename fails; a restart still allows nothing and nothing
// is left behind but the directory.
func TestRevocationWithUnwritableMarkerPath(t *testing.T) {
	s, srv, status, _, path := newFixture(t, routesMixed)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(FailClosedPath(path), 0o700); err != nil {
		t.Fatal(err)
	}
	status.Store(http.StatusForbidden)
	var pe *PersistError
	if err := fetch(s, srv); !errors.As(err, &pe) || pe.Step != PersistStepMarker {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(FailClosedPath(path) + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary marker left: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(raw)) != "{}" {
		t.Fatalf("routes file = %q %v", raw, err)
	}
	restarted := NewStore(path)
	_ = restarted.Load()
	if v := restarted.Current(); len(v.Routes) != 0 || !v.SyncedAt.IsZero() {
		t.Fatalf("after restart = %+v", v)
	}
}

// TestEmptyListIsNotAConfirmation: a persisted empty list loads with no
// sync time.
func TestEmptyListIsNotAConfirmation(t *testing.T) {
	s, srv, _, _, path := newFixture(t, `[]`)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	restarted := NewStore(path)
	if err := restarted.Load(); err != nil {
		t.Fatal(err)
	}
	if v := restarted.Current(); len(v.Routes) != 0 || !v.SyncedAt.IsZero() || v.FailClosedReason != "" {
		t.Fatalf("after restart = %+v", v)
	}
}
