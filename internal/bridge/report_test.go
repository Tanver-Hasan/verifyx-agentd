package bridge

import (
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

type fakeReporter struct {
	mu          sync.Mutex
	auth        []string // "allow" or the deny reason
	health      []bool
	fetches     [][2]any
	results     []string
	lockout     []lockoutReport
	dirInfo     [][2]any
	healthKinds []string
	durations   []time.Duration
}

func (r *fakeReporter) BridgeAuthentication(result string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, result)
	r.durations = append(r.durations, d)
}

func (r *fakeReporter) lastDuration() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.durations) == 0 {
		return -1
	}
	return r.durations[len(r.durations)-1]
}

func (r *fakeReporter) BridgeAuth(allowed bool, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if allowed {
		r.auth = append(r.auth, "allow")
		return
	}
	r.auth = append(r.auth, reason)
}

func (r *fakeReporter) BridgeLDAPHealth(reachable bool, kind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health = append(r.health, reachable)
	r.healthKinds = append(r.healthKinds, kind)
}

func (r *fakeReporter) BridgeJWKSFetch(ok bool, kids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fetches = append(r.fetches, [2]any{ok, len(kids)})
}

func (r *fakeReporter) BridgeDirectoryInfo(kind string, ncs int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dirInfo = append(r.dirInfo, [2]any{kind, ncs})
}

// newReportingHarness is newHarness with a reporter wired in.
func newReportingHarness(t *testing.T) (*harness, *fakeReporter) {
	t.Helper()
	rep := &fakeReporter{}
	return newHarnessWith(t, rep), rep
}

func writeJSONFile(t *testing.T, m map[string]any) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, t.TempDir(), "bridge.json", string(b))
}

func TestBridgeReportsAuthHealthAndJWKS(t *testing.T) {
	h, rep := newReportingHarness(t)
	if w := h.do(http.MethodGet, routeHealth, nil, false); w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	if w := h.do(http.MethodGet, routeHealth, nil, true); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	h.dir.mu.Lock()
	h.dir.pingErr = ldapconn.ErrUnavailable
	h.dir.mu.Unlock()
	if w := h.do(http.MethodGet, routeHealth, nil, true); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	h.dir.mu.Lock()
	h.dir.pingErr = ldapconn.ErrBindFailed
	h.dir.mu.Unlock()
	h.do(http.MethodGet, routeHealth, nil, true)
	// Unknown paths are not authorisation decisions.
	h.do(http.MethodGet, "/healthz", nil, true)

	rep.mu.Lock()
	defer rep.mu.Unlock()
	if len(rep.auth) != 4 || rep.auth[0] != "missing_authorization" || rep.auth[1] != "allow" || rep.auth[2] != "allow" {
		t.Fatalf("auth = %v", rep.auth)
	}
	if len(rep.health) != 3 || !rep.health[0] || rep.health[1] || rep.health[2] {
		t.Fatalf("health = %v", rep.health)
	}
	if rep.healthKinds[0] != "" || rep.healthKinds[1] != "unavailable" || rep.healthKinds[2] != "bind_failed" {
		t.Fatalf("health error kinds = %q", rep.healthKinds)
	}
	if len(rep.fetches) != 1 || rep.fetches[0] != [2]any{true, 1} {
		t.Fatalf("jwks fetches = %v", rep.fetches)
	}
}

type cursorDir struct{ fakeDir }

func (*cursorDir) OpenCursors() int { return 7 }

func TestOpenCursors(t *testing.T) {
	h := newHarness(t)
	if h.srv.OpenCursors() != 0 {
		t.Fatal("fake directory without a cursor table reported cursors")
	}
	srv, err := New(h.srv.cfg, Deps{Directory: &cursorDir{}})
	if err != nil {
		t.Fatal(err)
	}
	if srv.OpenCursors() != 7 {
		t.Fatal("cursor gauge not forwarded")
	}
}

func TestLoadConfigWithoutSecretsNeverReadsThePassword(t *testing.T) {
	m := baseConfig(t)
	l := ldapSection(m)
	delete(l, "bind_password_file")
	l["bind_password_env"] = "VERIFYX_TEST_BIND_PW"
	t.Setenv("VERIFYX_TEST_BIND_PW", "env-secret")
	path := writeJSONFile(t, m)

	cfg, err := LoadConfigWithoutSecrets(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAP.bindPassword != "" {
		t.Fatal("password loaded")
	}
	if v, ok := os.LookupEnv("VERIFYX_TEST_BIND_PW"); !ok || v != "env-secret" {
		t.Fatal("the password variable was read and cleared")
	}
	if _, err := ldapconn.New(cfg.DirectoryConfig(nil)); err == nil {
		t.Fatal("a config without the password must not make a bindable client")
	}
	if dc := cfg.DirectoryConfig(nil); dc.Address != "dc1.corp.example:636" || dc.Mode != "ldaps" || dc.ServerName != "dc1.corp.example" {
		t.Fatalf("directory config = %+v", dc)
	}

	// Source validation still applies.
	l["bind_password_file"] = "/x"
	if _, err := LoadConfigWithoutSecrets(writeJSONFile(t, m)); err == nil {
		t.Fatal("two password sources accepted")
	}
	delete(l, "bind_password_file")
	l["bind_password_env"] = "not a name"
	if _, err := LoadConfigWithoutSecrets(writeJSONFile(t, m)); err == nil {
		t.Fatal("invalid env name accepted")
	}
	// A missing password file is not an error without secrets, but is with.
	delete(l, "bind_password_env")
	l["bind_password_file"] = "/does/not/exist"
	p := writeJSONFile(t, m)
	if _, err := LoadConfigWithoutSecrets(p); err != nil {
		t.Fatalf("without secrets: %v", err)
	}
	if _, err := LoadConfig(p); err == nil {
		t.Fatalf("LoadConfig with a missing password file: %v", err)
	}
}

type lockoutReport struct {
	policy                                                  string
	threshold, duration, configured, effective, cooldownSec int
}

func (r *fakeReporter) BridgeLockoutPolicy(policy string, threshold, duration, configured, effective, cooldown int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lockout = append(r.lockout, lockoutReport{policy, threshold, duration, configured, effective, cooldown})
}

func (r *fakeReporter) lockouts() []lockoutReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]lockoutReport(nil), r.lockout...)
}

func TestPausedUsersAndInFlightAreCountsOnly(t *testing.T) {
	now := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	th := newFailureThrottle(time.Minute, func() time.Time { return now })
	b := Budget{MaxFailures: 2, Cooldown: time.Minute}
	for _, dn := range []string{"CN=a,DC=x", "CN=b,DC=x", "CN=c,DC=x"} {
		k := th.key(dn)
		for range 2 {
			if _, ok := th.begin(k, b); ok {
				th.end(k, dn != "CN=c,DC=x", false, b)
			}
		}
	}
	if got := th.paused(); got != 2 {
		t.Fatalf("paused = %d, want 2", got)
	}
	now = now.Add(2 * time.Minute)
	if got := th.paused(); got != 0 {
		t.Fatalf("paused after the cool-down = %d", got)
	}
	g := newRateGate(3, 60, func() time.Time { return now })
	r1, _ := g.acquire()
	r2, _ := g.acquire()
	if g.inFlight() != 2 {
		t.Fatalf("in flight = %d", g.inFlight())
	}
	r1()
	r2()
	if g.inFlight() != 0 {
		t.Fatal("in flight after release")
	}
}
