package diag

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

func tlsServer(t *testing.T, date time.Time) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !date.IsZero() {
			w.Header().Set("Date", date.UTC().Format(http.TimeFormat))
		}
		if strings.HasSuffix(r.URL.Path, "/jwks.json") {
			_, _ = io.WriteString(w, `{"keys":[{"kty":"EC"},{"kty":"EC"}]}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

// A certificate the system roots do not trust is what a TLS-inspecting
// proxy presents: the probe says so, names the issuer it read from the
// verification error, and never turns verification off.
func TestProbeHTTPSDetectsTLSInspection(t *testing.T) {
	srv, pool := tlsServer(t, time.Time{})
	r := probeHTTPS(context.Background(), "control_plane", srv.URL+"/", nil, false, time.Now)
	if r.Result == "ok" || r.HTTP != nil {
		t.Fatalf("untrusted certificate accepted: %+v", r)
	}
	if r.TLS == nil || !strings.Contains(r.TLS.Inspection, "not trusted by this host's system roots") ||
		!strings.Contains(r.TLS.Issuer, "Acme Co") || r.TLS.Verified {
		t.Fatalf("tls = %+v", r.TLS)
	}
	step := httpsStep("reach:control_plane", r)
	if step.Status != doctor.StatusFail || !strings.Contains(step.Hint, "TLS inspection") {
		t.Fatalf("step = %+v", step)
	}

	// Trusted (here: the test CA), but not a well-known public CA: a warning.
	r = probeHTTPS(context.Background(), "control_plane", srv.URL+"/", pool, false, time.Now)
	if r.Result != "ok" || r.TLS == nil || !r.TLS.Verified || r.HTTP.Status != http.StatusNotFound {
		t.Fatalf("trusted probe: %+v %+v", r, r.TLS)
	}
	if !strings.Contains(r.TLS.Inspection, "not a well-known public CA") || r.TLS.Version == "" || r.TLS.CipherSuite == "" {
		t.Fatalf("tls facts = %+v", r.TLS)
	}
	if len(r.TCP) == 0 || r.TLS.MS < 0 || r.HTTP.FirstByteMS <= 0 {
		t.Fatalf("timings missing: %+v", r)
	}
	if s := httpsStep("reach:control_plane", r); s.Status != doctor.StatusWarn {
		t.Fatalf("step = %+v", s)
	}
}

func TestProbeHTTPSCountsJWKSAndMeasuresSkew(t *testing.T) {
	srv, pool := tlsServer(t, time.Now().Add(-5*time.Minute))
	r := probeHTTPS(context.Background(), "issuer", srv.URL+"/.well-known/jwks.json", pool, true, time.Now)
	if r.HTTP == nil || r.HTTP.Keys == nil || *r.HTTP.Keys != 2 {
		t.Fatalf("http = %+v", r.HTTP)
	}
	if r.HTTP.DateSkewS == nil || *r.HTTP.DateSkewS < 290 || *r.HTTP.DateSkewS > 310 {
		t.Fatalf("skew = %v", r.HTTP.DateSkewS)
	}
	tf := timeFacts(time.Now(), &r, nil, nil)
	if !strings.HasPrefix(tf.Verdict, "fail") {
		t.Fatalf("verdict = %q", tf.Verdict)
	}
}

func TestPublicCARecognition(t *testing.T) {
	for name, want := range map[string]bool{"ISRG Root X1": true, "GTS Root R1": true, "DigiCert Global Root G2": true,
		"Contoso Inspection CA": false, "Acme Co": false} {
		c := &x509.Certificate{}
		c.Subject.CommonName = name
		if got := isPublicCA(c); got != want {
			t.Errorf("%s = %v", name, got)
		}
	}
}

func TestProxyValueNeverKeepsCredentials(t *testing.T) {
	cases := map[string]string{
		"http://PLANT-PROXY-USER:PLANT-PROXY-PASS@proxy.corp.example:3128": "http://proxy.corp.example:3128",
		"PLANT-PROXY-USER:PLANT-PROXY-PASS@proxy.corp.example:8080":        "http://proxy.corp.example:8080",
		"https://proxy.corp.example":                                       "https://proxy.corp.example",
		"":                                                                 "empty",
		"http://%zz":                                                       "set (not a valid URL)",
	}
	for in, want := range cases {
		if got := proxyValue("HTTPS_PROXY", in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if got := proxyValue("no_proxy", "internal.corp.example"); got != "set" {
		t.Errorf("NO_PROXY = %q", got)
	}
	t.Setenv("HTTPS_PROXY", "http://PLANT-PROXY-USER:PLANT-PROXY-PASS@proxy.corp.example:3128")
	raw := jsonDoc(collectNetwork())
	if bytes.Contains(raw, []byte("PLANT-PROXY")) || !bytes.Contains(raw, []byte("proxy.corp.example:3128")) {
		t.Fatalf("network.json: %s", raw)
	}
}

func listener(t *testing.T) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return host, port
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	return port
}

func TestEndpointProbeAndStepHideTheHostByDefault(t *testing.T) {
	host, port := listener(t)
	r := probeEndpoint(context.Background(), "edge-1", host, port)
	if r.Result != "ok" || r.UDP != "socket ok" || len(r.TCP) != 1 {
		t.Fatalf("%+v", r)
	}
	r.Host = "region9.connector.example" // as the real endpoints are named
	s := endpointStep(r)
	if strings.Contains(s.Text(false), "region9") || !strings.Contains(s.Text(true), "region9") {
		t.Fatalf("summary %q detail %q", s.Text(false), s.Text(true))
	}
	r = probeEndpoint(context.Background(), "edge-2", host, closedPort(t))
	if r.Result != "tcp_failed" || endpointStep(r).Status != doctor.StatusFail {
		t.Fatalf("%+v", r)
	}
	r = probeEndpoint(context.Background(), "edge-3", "no-such-host.invalid", "7844")
	if r.Result != "dns_failed" || endpointStep(r).Status != doctor.StatusFail {
		t.Fatalf("%+v", r)
	}
}

func TestPathTest(t *testing.T) {
	host, port := listener(t)
	p := pathTest(context.Background(), net.JoinHostPort(host, port), 3)
	if p.Attempts != 3 || p.Failures != 0 || p.MaxMS < p.MinMS {
		t.Fatalf("%+v", p)
	}
	p = pathTest(context.Background(), net.JoinHostPort(host, closedPort(t)), 5)
	if p.Attempts != 2 || p.Failures != 2 || !strings.Contains(p.Note, "two consecutive") {
		t.Fatalf("%+v", p)
	}
	s := pathStep(Reach{Label: "edge-1", Host: host, Path: p})
	if s.Status != doctor.StatusFail {
		t.Fatalf("%+v", s)
	}
	if s := pathStep(Reach{Label: "control_plane", Host: host, Proxy: "http://proxy:3128", Path: p}); s.Status != doctor.StatusWarn {
		t.Fatalf("proxied: %+v", s)
	}
}

func TestProbeDirectoryTriesEveryAddressWithTLS(t *testing.T) {
	ls, err := ldaptest.New()
	if err != nil {
		t.Fatal(err)
	}
	ls.ADFixture(0)
	if err := ls.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	pw := filepath.Join(dir, "pw")
	_ = os.WriteFile(ca, ls.CAPEM, 0o600)
	_ = os.WriteFile(pw, []byte(ldaptest.ServicePass), 0o600)
	raw, _ := json.Marshal(map[string]any{"issuer": "https://issuer.example", "connector_id": "conn_abc",
		"ldap": map[string]any{"url": "ldaps://" + ls.Addr(), "ca_file": ca, "bind_dn": ldaptest.ServiceDN,
			"bind_password_file": pw, "base_dn": ldaptest.BaseDN}})
	cfg, err := bridge.ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := probeDirectory(context.Background(), cfg.DirectoryConfig(nil))
	if r.Result != "ok" || r.TLS == nil || !r.TLS.Verified || len(r.TCP) == 0 {
		t.Fatalf("%+v %+v", r, r.TLS)
	}
	// The fake directory's certificate expires within a day.
	if s := directoryStep(r); s.Status != doctor.StatusWarn || !strings.Contains(s.Hint, "renew") || !strings.Contains(s.Detail, "1 of 1") {
		t.Fatalf("%+v", s)
	}
	// A server name the certificate does not carry fails the handshake.
	dc := cfg.DirectoryConfig(nil)
	dc.ServerName = "wrong.example"
	r = probeDirectory(context.Background(), dc)
	if r.Result != "tls_failed" || directoryStep(r).Status != doctor.StatusFail {
		t.Fatalf("%+v", r)
	}
}

func TestLikelyCause(t *testing.T) {
	steps := []doctor.Report{
		{Name: "system", Status: doctor.StatusOK},
		{Name: "state", Status: doctor.StatusWarn, Detail: "not enrolled", Hint: "enroll"},
		{Name: "ldap_bind", Status: doctor.StatusFail, Detail: "rejected", Hint: "check the bind password"},
		{Name: "reach:edge-1", Status: doctor.StatusFail, Detail: "x"},
	}
	c := likelyCause(steps, nil)
	if c.Hop != status.HopServiceAccount || c.Source != "ldap_bind" || c.Action != "check the bind password" {
		t.Fatalf("%+v", c)
	}
	snap := &status.Snapshot{Overall: status.Overall{State: "degraded", Reasons: []string{status.ReasonLDAPUnreachable}}}
	snap.Bridge.LDAPErrorKind = "bind_failed"
	if c := likelyCause(steps, snap); c.Hop != status.HopServiceAccount || !strings.HasPrefix(c.Source, "running agent") {
		t.Fatalf("%+v", c)
	}
	if c := likelyCause(steps[:2], nil); c.Hop != status.HopControlPlane || !strings.Contains(c.Summary, "No check failed") {
		t.Fatalf("%+v", c)
	}
	if c := likelyCause(steps[:1], nil); c.Summary != "No problem found." {
		t.Fatalf("%+v", c)
	}
	for name, hop := range map[string]string{"tunnel_tcp:edge-1": status.HopNetwork, "path:edge-2": status.HopNetwork,
		"clock_skew": status.HopClock, "reach:issuer": status.HopSigningKeys, "ldap_tls": status.HopDirectory,
		"reach:directory": status.HopDirectory, "control_plane_https": status.HopControlPlane, "file_access:x": status.HopUnknown} {
		if got := hopFor(name); got != hop {
			t.Errorf("%s = %s, want %s", name, got, hop)
		}
	}
}

func TestCollectSystemNeverFails(t *testing.T) {
	s := collectSystem("9.9.9", filepath.Join(t.TempDir(), "missing-transport"), "path", filepath.Join(t.TempDir(), "a", "b"), time.Now())
	if s.CPUs < 1 || s.GoVersion == "" || s.AgentVersion != "9.9.9" || s.Executable.SHA256 == "" {
		t.Fatalf("%+v", s)
	}
	if s.Transport.SHA256 != "" || s.Transport.Note == "" {
		t.Fatalf("transport = %+v", s.Transport)
	}
	if s.StateVolumeMB == nil {
		t.Log("free disk space unavailable on this platform")
	}
	exe, _ := os.Executable()
	if b := collectSystem("x", exe, "flag", "", time.Now()).Transport; len(b.SHA256) != 64 {
		t.Fatalf("hash = %+v", b)
	}
}

func TestHealthReportOmitsTheTransportVersionTag(t *testing.T) {
	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc"})
	reg.SetTransportVersion("2026.11.1")
	raw, _ := json.Marshal(healthReport(reg.Snapshot()))
	if bytes.Contains(raw, []byte("2026.11.1")) || !bytes.Contains(raw, []byte(`"tunnel"`)) {
		t.Fatalf("%s", raw)
	}
}

func TestArchiveManifestAndOwnerOnlyWrite(t *testing.T) {
	res := &Result{Started: time.Now().UTC(), Finished: time.Now().UTC(), version: "1.2.3",
		Steps:   []doctor.Report{{Name: "system", Status: doctor.StatusOK, Detail: "ok"}},
		Entries: []bundle.Entry{{Name: "system.json", Content: []byte("{}\n")}}, flags: map[string]string{"quick": "true"}}
	entries := res.Archive()
	if entries[0].Name != "summary.txt" || entries[len(entries)-1].Name != "manifest.json" {
		t.Fatalf("order: %v", Names(entries))
	}
	var m struct {
		Files []struct {
			Name   string `json:"name"`
			Bytes  int    `json:"bytes"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		NotIncluded []string `json:"not_included"`
	}
	if err := json.Unmarshal(entries[len(entries)-1].Content, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != len(entries)-1 || len(m.NotIncluded) == 0 {
		t.Fatalf("manifest = %+v", m)
	}
	for i, f := range m.Files {
		sum := sha256.Sum256(entries[i].Content)
		if f.Name != entries[i].Name || f.Bytes != len(entries[i].Content) || f.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("manifest entry %d = %+v", i, f)
		}
	}

	path := filepath.Join(t.TempDir(), "out.zip")
	size, err := WriteArchive(path, false, entries, res.Finished)
	if err != nil || size == 0 {
		t.Fatal(err)
	}
	if err := localfile.CheckOwnerOnly(path); err != nil {
		t.Fatalf("not owner-only: %v", err)
	}
	if _, err := WriteArchive(path, false, entries, res.Finished); !errors.Is(err, ErrExists) {
		t.Fatalf("overwrote without force: %v", err)
	}
	if _, err := WriteArchive(path, true, entries, res.Finished); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if len(zr.File) != len(entries) {
		t.Fatalf("%d files", len(zr.File))
	}
}

// fakeResolver makes lookup return addrs for every name.
func fakeResolver(t *testing.T, addrs ...string) {
	t.Helper()
	old := lookupHost
	lookupHost = func(context.Context, string) ([]string, error) { return addrs, nil }
	t.Cleanup(func() { lookupHost = old })
}

// A dead first address does not fail the endpoint when a later one accepts,
// the way a dialer given the host name behaves; every attempt is recorded.
func TestProbeEndpointTriesEveryAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	// Nothing listens on 127.0.0.1:<dead>; take a free port and close it.
	dl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = dl.Close()

	// Same port, two addresses: ::1 has no listener on it (ln is IPv4 only).
	fakeResolver(t, "::1", "127.0.0.1")
	r := probeEndpoint(context.Background(), "edge-1", "edge.example", port)
	if r.Result != "ok" || len(r.TCP) != 2 || r.TCP[0].Error == "" || r.TCP[1].Error != "" ||
		r.TCP[1].Address != ln.Addr().String() {
		t.Fatalf("reach = %+v", r)
	}
	if s := endpointStep(r); s.Status == doctor.StatusFail || !strings.Contains(s.Detail, "after 1 unreachable address") {
		t.Fatalf("step = %+v", s)
	}

	// Every address dead: the hop fails and names how many were tried.
	_, deadPort, _ := net.SplitHostPort(dl.Addr().String())
	fakeResolver(t, "::1", "127.0.0.1")
	r = probeEndpoint(context.Background(), "edge-1", "edge.example", deadPort)
	if r.Result != "tcp_failed" || len(r.TCP) != 2 {
		t.Fatalf("reach = %+v", r)
	}
	if s := endpointStep(r); s.Status != doctor.StatusFail || !strings.Contains(s.Detail, "all 2 addresses") {
		t.Fatalf("step = %+v", s)
	}
}

// Happy Eyeballs calls ConnectStart/ConnectDone from concurrent dial
// goroutines, and a losing dial may report after the request returned. The
// recorder must take that without a data race (go test -race) and time each
// connect from its own address's start.
func TestTraceRecorderConcurrentConnects(t *testing.T) {
	rec := newTraceRecorder()
	tr := rec.trace()
	const n = 50
	done := make(chan struct{})
	for i := range n {
		go func() {
			defer func() { done <- struct{}{} }()
			addr := net.JoinHostPort("192.0.2."+strconv.Itoa(i), "443")
			tr.ConnectStart("tcp", addr)
			var err error
			if i%2 == 0 {
				err = errors.New("refused")
			}
			tr.ConnectDone("tcp", addr, err)
			tr.GotFirstResponseByte()
		}()
	}
	// The caller copies while dials are still reporting.
	var r Reach
	for range n / 2 {
		rec.copyInto(&r)
		<-done
	}
	for range n - n/2 {
		<-done
	}
	rec.copyInto(&r)
	if len(r.TCP) != n {
		t.Fatalf("recorded %d connects, want %d", len(r.TCP), n)
	}
	seen := map[string]bool{}
	for _, c := range r.TCP {
		seen[c.Address] = true
	}
	if len(seen) != n {
		t.Fatalf("connect records lost or duplicated: %d distinct", len(seen))
	}
}

// shortEndpointLimits shrinks endpointLimits and replaces the dialer with
// dial for one test.
func shortEndpointLimits(t *testing.T, budget, dialMax, floor time.Duration, maxAddrs int,
	dial func(ctx context.Context, addr string, timeout time.Duration) Connect) {
	t.Helper()
	oldLimits, oldDial := endpointLimits, dialEndpoint
	endpointLimits.Budget, endpointLimits.DialMax, endpointLimits.DialFloor, endpointLimits.MaxAddrs = budget, dialMax, floor, maxAddrs
	dialEndpoint = dial
	t.Cleanup(func() { endpointLimits, dialEndpoint = oldLimits, oldDial })
}

// Two hanging addresses must not use up the budget before a third one
// that accepts is tried: each address gets its share of the budget.
func TestProbeEndpointHangingAddressesDoNotStarveLaterOnes(t *testing.T) {
	var timeouts []time.Duration
	shortEndpointLimits(t, 300*time.Millisecond, 200*time.Millisecond, 20*time.Millisecond, 8,
		func(ctx context.Context, addr string, timeout time.Duration) Connect {
			timeouts = append(timeouts, timeout)
			if strings.HasPrefix(addr, "192.0.2.3:") {
				return Connect{Address: addr, MS: 1}
			}
			select { // a blackhole: nothing answers until the timeout
			case <-time.After(timeout):
			case <-ctx.Done():
			}
			return Connect{Address: addr, MS: timeout.Milliseconds(), Error: "timeout"}
		})
	fakeResolver(t, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	r := probeEndpoint(context.Background(), "edge-1", "edge.example", "7844")
	if r.Result != "ok" || len(r.TCP) != 3 || r.TCP[2].Error != "" || r.Untried != 0 {
		t.Fatalf("reach = %+v (timeouts %v)", r, timeouts)
	}
	if timeouts[0] > 100*time.Millisecond {
		t.Fatalf("first address got %v of a 300ms budget shared by 3", timeouts[0])
	}
	if s := endpointStep(r); s.Status == doctor.StatusFail || !strings.Contains(s.Detail, "after 2 unreachable address") {
		t.Fatalf("step = %+v", s)
	}
}

// Addresses beyond MaxAddrs are not tried, and the step says so instead of
// claiming every address failed.
func TestProbeEndpointReportsUntriedAddresses(t *testing.T) {
	shortEndpointLimits(t, 300*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond, 2,
		func(_ context.Context, addr string, _ time.Duration) Connect {
			return Connect{Address: addr, Error: "connect_failed"}
		})
	fakeResolver(t, "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")
	r := probeEndpoint(context.Background(), "edge-1", "edge.example", "7844")
	if r.Result != "tcp_failed" || len(r.TCP) != 2 || r.Untried != 2 {
		t.Fatalf("reach = %+v", r)
	}
	s := endpointStep(r)
	if s.Status != doctor.StatusFail || !strings.Contains(s.Detail, "2 address(es) not tried") ||
		!strings.Contains(s.Detail, "the 2 address(es) tried") || strings.Contains(s.Detail, "all ") {
		t.Fatalf("step = %+v", s)
	}
}

func TestEndpointDialTimeout(t *testing.T) {
	shortEndpointLimits(t, 10*time.Second, 5*time.Second, time.Second, 8, nil)
	for _, tc := range []struct {
		remaining time.Duration
		left      int
		want      time.Duration
	}{
		{10 * time.Second, 1, 5 * time.Second},         // capped at DialMax
		{10 * time.Second, 4, 2500 * time.Millisecond}, // fair share
		{2 * time.Second, 8, time.Second},              // floor
		{-time.Second, 3, time.Second},                 // budget spent: still the floor
	} {
		if got := endpointDialTimeout(tc.remaining, tc.left); got != tc.want {
			t.Errorf("endpointDialTimeout(%v, %d) = %v, want %v", tc.remaining, tc.left, got, tc.want)
		}
	}
}
