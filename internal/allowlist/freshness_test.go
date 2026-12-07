package allowlist

import (
	"net/http"
	"os"
	"testing"
	"time"
)

func TestSyncedAtTracksConfirmationOnly(t *testing.T) {
	s, srv, status, _, path := newFixture(t, routesMixed)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	if v := s.Current(); !v.SyncedAt.IsZero() || len(v.Routes) != 0 {
		t.Fatalf("fresh store = %+v", v)
	}
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	v := s.Current()
	if !v.SyncedAt.Equal(now) || len(v.Routes) != 3 || v.FailClosedReason != "" {
		t.Fatalf("after fetch = %+v", v)
	}
	if st := s.State(); !st.SyncedAt.Equal(now) {
		t.Fatalf("State.SyncedAt = %v", st.SyncedAt)
	}

	// A 5xx keeps the list but does not confirm it.
	first := v
	now = now.Add(time.Minute)
	status.Store(http.StatusBadGateway)
	if err := fetch(s, srv); err == nil {
		t.Fatal("502 accepted")
	}
	if v := s.Current(); !v.SyncedAt.Equal(first.SyncedAt) || len(v.Routes) != 3 || v.Version != first.Version {
		t.Fatalf("after 502 = %+v", v)
	}

	// A reload takes the persisted file's modification time.
	mtime := now.Add(-3 * time.Minute)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if v := s.Current(); !v.SyncedAt.Equal(mtime) || v.Version == first.Version {
		t.Fatalf("after load = %+v", v)
	}

	// A modification time in the future makes the age unknown.
	future := now.Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if v := s.Current(); !v.SyncedAt.IsZero() || len(v.Routes) != 3 {
		t.Fatalf("future mtime = %+v", v)
	}

	// Emptied to deny all: no confirmed list.
	status.Store(http.StatusOK)
	if err := fetch(s, srv); err != nil {
		t.Fatal(err)
	}
	status.Store(http.StatusUnauthorized)
	_ = fetch(s, srv)
	if v := s.Current(); !v.SyncedAt.IsZero() || v.FailClosedReason != FailClosedUnauthorized {
		t.Fatalf("after 401 = %+v", v)
	}
}

func TestLoadMissingOrBrokenHasNoSyncTime(t *testing.T) {
	_, _, _, _, path := newFixture(t, routesMixed)
	s := NewStore(path) // nothing persisted yet
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	if v := s.Current(); !v.SyncedAt.IsZero() {
		t.Fatalf("missing file = %+v", v)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err == nil {
		t.Fatal("broken file loaded")
	}
	if v := s.Current(); !v.SyncedAt.IsZero() || v.FailClosedReason != FailClosedLoadFailed {
		t.Fatalf("broken file = %+v", v)
	}
}
