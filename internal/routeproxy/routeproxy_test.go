package routeproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
)

// syncedLogBuffer is a goroutine-safe log sink.
type syncedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeReporter struct {
	mu      sync.Mutex
	serving []bool
	counts  map[string]int
}

func (f *fakeReporter) RouteProxyServing(serving bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.serving = append(f.serving, serving)
}

func (f *fakeReporter) RouteProxyRequest(outcome, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts == nil {
		f.counts = map[string]int{}
	}
	f.counts[outcome+"/"+reason]++
}

func (f *fakeReporter) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[key]
}

type harness struct {
	t      *testing.T
	proxy  *Server
	addr   string // proxy host:port
	logs   *syncedLogBuffer
	rep    *fakeReporter
	client *http.Client
}

// storeWith persists routes the way Store.Fetch does and returns the loaded
// store.
func storeWith(t *testing.T, routes ...allowlist.Route) *allowlist.Store {
	t.Helper()
	s, _ := storeAt(t, routes...)
	return s
}

func storeAt(t *testing.T, routes ...allowlist.Route) (*allowlist.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "routes.json")
	doc := map[string]allowlist.Route{}
	for _, r := range routes {
		doc[r.RouteName] = r
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := allowlist.NewStore(path)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	return s, path
}

func start(t *testing.T, src Source, mutate func(*Config)) *harness {
	t.Helper()
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncedLogBuffer{}
	rep := &fakeReporter{}
	cfg := Config{
		Routes:   src,
		Logger:   slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Reporter: rep,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(ln, cfg)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return &harness{
		t: t, proxy: p, addr: ln.Addr().String(), logs: logs, rep: rep,
		client: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// get sends an origin-form request to the proxy with the given Host.
func (h *harness) get(host, path string, hdr http.Header) *http.Response {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+h.addr+path, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Host = host
	res, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

// raw writes a raw HTTP/1.1 request to the proxy and reads the response.
func (h *harness) raw(request string) *http.Response {
	h.t.Helper()
	conn, err := net.DialTimeout("tcp", h.addr, 5*time.Second)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		h.t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func body(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func upstream(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func echoUpstream(t *testing.T) *httptest.Server {
	return upstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Host", r.Host)
		fmt.Fprintf(w, "hello %s %s", r.Method, r.URL.Path)
	})
}

func expectRefused(t *testing.T, h *harness, res *http.Response, reason string) {
	t.Helper()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", res.StatusCode)
	}
	if b := body(t, res); b != refusalBody {
		t.Fatalf("body = %q", b)
	}
	if h.rep.count(OutcomeRefused+"/"+reason) == 0 {
		t.Fatalf("refusal %q not reported: %v", reason, h.rep.counts)
	}
}

func TestListedRouteForwarded(t *testing.T) {
	up := echoUpstream(t)
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL, Kind: allowlist.KindAgent}), nil)
	res := h.get(hostOf(t, up.URL), "/a/b?x=1", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if b := body(t, res); b != "hello GET /a/b" {
		t.Fatalf("body = %q", b)
	}
	if got := res.Header.Get("X-Upstream-Host"); got != hostOf(t, up.URL) {
		t.Fatalf("upstream saw Host %q", got)
	}
	if h.rep.count(OutcomeForwarded+"/") != 1 {
		t.Fatalf("forwarded not reported: %v", h.rep.counts)
	}
	// Absolute-form with the listed scheme is forwarded too.
	res = h.raw("GET " + up.URL + "/abs HTTP/1.1\r\nHost: ignored.example:1\r\nConnection: close\r\n\r\n")
	if res.StatusCode != http.StatusOK || body(t, res) != "hello GET /abs" {
		t.Fatalf("absolute-form: %d", res.StatusCode)
	}
}

func TestFirstPartyRouteMatchedLikeAnyOther(t *testing.T) {
	up := echoUpstream(t)
	h := start(t, storeWith(t, allowlist.Route{RouteName: "directory", Upstream: up.URL, Kind: allowlist.KindFirstParty}), nil)
	if res := h.get(hostOf(t, up.URL), "/v1/health", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	_, port, _ := net.SplitHostPort(hostOf(t, up.URL))
	expectRefused(t, h, h.get("10.9.9.9:"+port, "/v1/health", nil), ReasonUnlistedHost)
}

func TestHTTPSUpstreamVerified(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls ok")
	}))
	t.Cleanup(up.Close)
	route := allowlist.Route{RouteName: "secure", Upstream: up.URL}
	pool := up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	h := start(t, storeWith(t, route), func(c *Config) { c.RootCAs = pool })
	res := h.get(hostOf(t, up.URL), "/", nil)
	if res.StatusCode != http.StatusOK || body(t, res) != "tls ok" {
		t.Fatalf("status = %d", res.StatusCode)
	}

	// Without the test CA the certificate is not trusted: 502, never sent.
	h2 := start(t, storeWith(t, route), nil)
	res = h2.get(hostOf(t, up.URL), "/", nil)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("untrusted upstream: status = %d", res.StatusCode)
	}
	if h2.rep.count(OutcomeUpstreamFailed+"/") != 1 || !strings.Contains(h2.logs.String(), `"error_kind":"tls"`) {
		t.Fatalf("upstream failure not reported: %v %s", h2.rep.counts, h2.logs.String())
	}
}

func TestUnlistedHostWrongPortWrongSchemeRefused(t *testing.T) {
	up := echoUpstream(t)
	host := hostOf(t, up.URL)
	ip, port, _ := net.SplitHostPort(host)
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL}), nil)

	expectRefused(t, h, h.get("10.0.0.99:"+port, "/", nil), ReasonUnlistedHost)
	expectRefused(t, h, h.get("crm.example:"+port, "/", nil), ReasonUnlistedHost)
	otherPort := "1"
	if port == otherPort {
		otherPort = "2"
	}
	expectRefused(t, h, h.get(ip+":"+otherPort, "/", nil), ReasonPortNotListed)
	expectRefused(t, h, h.raw("GET https://"+host+"/ HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"), ReasonSchemeNotListed)
	expectRefused(t, h, h.raw("GET ftp://"+host+"/ HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"), ReasonSchemeNotListed)
	expectRefused(t, h, h.raw("CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), ReasonConnectNotSupported)
}

func TestHostHeaderSpoofRefused(t *testing.T) {
	up := echoUpstream(t)
	host := hostOf(t, up.URL)
	ip, port, _ := net.SplitHostPort(host)
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL}), nil)

	for _, bad := range []string{
		ip,                            // no port
		host + "@evil.example",        // userinfo trick
		"evil.example/" + host,        // path in host
		ip + ":" + port + ":" + port,  // two ports
		ip + ":+" + port,              // signed port
		"evil.example:" + port + "\t", // control character
	} {
		res := h.raw("GET / HTTP/1.1\r\nHost: " + bad + "\r\nConnection: close\r\n\r\n")
		if res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusBadRequest {
			t.Errorf("Host %q: status = %d", bad, res.StatusCode)
		}
	}
	// The proxy's own address, a DNS-rebinding name and a host that is
	// listed only on another port are refused.
	expectRefused(t, h, h.get(h.addr, "/", nil), ReasonUnlistedHost)
	expectRefused(t, h, h.get("rebind.attacker.example:"+port, "/", nil), ReasonUnlistedHost)
	// Absolute-form: the request line wins over a listed Host header.
	expectRefused(t, h, h.raw("GET http://10.0.0.99:"+port+"/ HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"), ReasonUnlistedHost)
	if h.rep.count(OutcomeForwarded+"/") != 0 {
		t.Fatalf("a spoofed request was forwarded: %v", h.rep.counts)
	}
}

func TestRouteBackToProxyRefused(t *testing.T) {
	// The route is set after start, once the proxy's own port is known.
	src := &mutableSource{}
	h := start(t, src, nil)
	self := h.addr
	src.set(allowlist.View{Routes: []allowlist.Route{{RouteName: "self", Upstream: "http://" + self}}, SyncedAt: time.Now(), Version: 1})
	expectRefused(t, h, h.get(self, "/", nil), ReasonLoop)
}

type mutableSource struct {
	mu sync.Mutex
	v  allowlist.View
}

func (m *mutableSource) set(v allowlist.View) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v = v
}

func (m *mutableSource) Current() allowlist.View {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.v
}

func TestMissingListRefusesEverything(t *testing.T) {
	up := echoUpstream(t)
	s := allowlist.NewStore(filepath.Join(t.TempDir(), "routes.json"))
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	h := start(t, s, nil)
	expectRefused(t, h, h.get(hostOf(t, up.URL), "/", nil), ReasonNoList)
	if allowing, reason, _ := h.proxy.ListState(); allowing || reason != ReasonNoList {
		t.Fatalf("ListState = %v %q", allowing, reason)
	}
}

func TestStaleListRefusesEverything(t *testing.T) {
	up := echoUpstream(t)
	route := allowlist.Route{RouteName: "crm", Upstream: up.URL}

	// Clock past the limit.
	h := start(t, storeWith(t, route), func(c *Config) {
		c.MaxAge = 5 * time.Minute
		c.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	})
	expectRefused(t, h, h.get(hostOf(t, up.URL), "/", nil), ReasonStale)

	// A persisted list whose file is older than the default limit.
	s, path := storeAt(t, route)
	h2 := start(t, s, nil)
	if res := h2.get(hostOf(t, up.URL), "/", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("fresh list: status = %d", res.StatusCode)
	}
	old := time.Now().Add(-DefaultMaxAge - time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	expectRefused(t, h2, h2.get(hostOf(t, up.URL), "/", nil), ReasonStale)
	if allowing, reason, synced := h2.proxy.ListState(); allowing || reason != ReasonStale || synced.IsZero() {
		t.Fatalf("ListState = %v %q %v", allowing, reason, synced)
	}
}

func TestUnreadableListFailsClosed(t *testing.T) {
	up := echoUpstream(t)
	path := filepath.Join(t.TempDir(), "routes.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := allowlist.NewStore(path)
	if err := s.Load(); err == nil {
		t.Fatal("garbage loaded")
	}
	h := start(t, s, nil)
	expectRefused(t, h, h.get(hostOf(t, up.URL), "/", nil), ReasonFailClosed)

	// A directory where the file should be cannot be read either.
	dir := filepath.Join(t.TempDir(), "routes.json")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s2 := allowlist.NewStore(dir)
	if err := s2.Load(); err == nil {
		t.Fatal("directory loaded")
	}
	h2 := start(t, s2, nil)
	expectRefused(t, h2, h2.get(hostOf(t, up.URL), "/", nil), ReasonFailClosed)
}

func TestHopByHopHeadersStrippedBothWays(t *testing.T) {
	var got http.Header
	up := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Connection", "X-Resp-Hop")
		w.Header().Set("X-Resp-Hop", "secret")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Proxy-Authenticate", "Basic")
		w.Header().Set("Proxy-Extra", "x")
		w.Header().Set("X-End-To-End", "kept")
		_, _ = io.WriteString(w, "ok")
	})
	host := hostOf(t, up.URL)
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL}), nil)
	res := h.raw("GET / HTTP/1.1\r\nHost: " + host + "\r\n" +
		"Connection: X-Hop, keep-alive\r\nX-Hop: secret\r\nKeep-Alive: timeout=5\r\n" +
		"Proxy-Authorization: Basic Zm9vOmJhcg==\r\nProxy-Connection: keep-alive\r\nProxy-Extra: y\r\n" +
		"TE: gzip\r\nTrailer: X-T\r\nX-End-To-End: kept\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	for _, k := range []string{"X-Hop", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "Proxy-Extra", "Te", "Trailer"} {
		if v, ok := got[k]; ok {
			t.Errorf("upstream received %s: %q", k, v)
		}
	}
	if got.Get("X-End-To-End") != "kept" {
		t.Errorf("end-to-end header lost: %v", got)
	}
	if got.Get("X-Forwarded-For") != "198.51.100.7" {
		t.Errorf("X-Forwarded-For changed: %q", got.Get("X-Forwarded-For"))
	}
	for _, k := range []string{"X-Resp-Hop", "Keep-Alive", "Proxy-Authenticate", "Proxy-Extra"} {
		if v, ok := res.Header[k]; ok {
			t.Errorf("caller received %s: %q", k, v)
		}
	}
	if res.Header.Get("X-End-To-End") != "kept" {
		t.Errorf("end-to-end response header lost: %v", res.Header)
	}

	// An upgrade is refused rather than tunnelled.
	expectRefused(t, h, h.raw("GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), ReasonUpgradeNotSupported)
}

func TestRedirectNotFollowed(t *testing.T) {
	up := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			t.Error("the proxy followed a redirect")
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL}), nil)
	res := h.get(hostOf(t, up.URL), "/", nil)
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/target" {
		t.Fatalf("status = %d, location %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestUnusableUpstreamsNeverMatched(t *testing.T) {
	up := echoUpstream(t)
	host := hostOf(t, up.URL)
	for _, u := range []string{
		"http://user:pw@" + host,
		"http://" + host + "/base",
		"http://" + host + "/?q=1",
		"http://" + host + "/#f",
		"ftp://" + host,
		"//" + host,
	} {
		h := start(t, storeWith(t, allowlist.Route{RouteName: "r", Upstream: u}), nil)
		if res := h.get(host, "/", nil); res.StatusCode != http.StatusForbidden {
			t.Errorf("upstream %q: status = %d", u, res.StatusCode)
		}
	}
}

func TestDialPinnedToRoute(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s, err := New(ln, Config{Routes: &mutableSource{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.dial(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, errDialRefused) {
		t.Fatalf("dial without a target: %v", err)
	}
	ctx := context.WithValue(context.Background(), ctxKey{}, target{dial: "10.0.0.1:80"})
	if _, err := s.dial(ctx, "tcp", ln.Addr().String()); !errors.Is(err, errDialRefused) {
		t.Fatalf("dial to another address: %v", err)
	}
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	ctx = context.WithValue(context.Background(), ctxKey{}, target{dial: up.Addr().String()})
	c, err := s.dial(ctx, "tcp", up.Addr().String())
	if err != nil {
		t.Fatalf("dial to the route: %v", err)
	}
	_ = c.Close()
}

type fakeListener struct{ addr net.Addr }

func (f fakeListener) Accept() (net.Conn, error) { return nil, errors.New("closed") }
func (f fakeListener) Close() error              { return nil }
func (f fakeListener) Addr() net.Addr            { return f.addr }

func TestNonLoopbackListenRefused(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.1:7395", "[::]:0", "example.com:7395", "7395", ""} {
		if ln, err := Listen(context.Background(), addr); err == nil {
			_ = ln.Close()
			t.Errorf("Listen(%q) accepted", addr)
		}
	}
	ln := fakeListener{addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 7395}}
	if _, err := New(ln, Config{Routes: &mutableSource{}}); err == nil {
		t.Fatal("New accepted a non-loopback listener")
	}
}

func TestMaxAgeBounds(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, d := range []time.Duration{time.Second, 25 * time.Hour, -time.Minute} {
		if _, err := New(ln, Config{Routes: &mutableSource{}, MaxAge: d}); err == nil {
			t.Errorf("MaxAge %s accepted", d)
		}
	}
}

func TestLogsCarryNoSecrets(t *testing.T) {
	const (
		bearer   = "Bearer sk-live-SECRETBEARER123"
		query    = "code=SECRETQUERY456"
		pathPart = "SECRETPATH789"
		cookie   = "session=SECRETCOOKIE"
	)
	up := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != bearer {
			t.Error("Authorization not forwarded")
		}
		_, _ = io.WriteString(w, "ok")
	})
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL}), nil)
	hdr := http.Header{"Authorization": {bearer}, "Cookie": {cookie}}
	if res := h.get(hostOf(t, up.URL), "/"+pathPart+"?"+query, hdr); res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	_, port, _ := net.SplitHostPort(hostOf(t, up.URL))
	h.get("unlisted-SECRETHOST.example:"+port, "/"+pathPart+"?"+query, hdr)
	// An upstream that is down.
	down := upstream(t, func(http.ResponseWriter, *http.Request) {})
	downHost := hostOf(t, down.URL)
	down.Close()
	h2 := start(t, storeWith(t, allowlist.Route{RouteName: "down", Upstream: "http://" + downHost}), nil)
	if res := h2.get(downHost, "/"+pathPart+"?"+query, hdr); res.StatusCode != http.StatusBadGateway {
		t.Fatalf("down upstream: status = %d", res.StatusCode)
	}

	logs := h.logs.String() + h2.logs.String()
	for _, want := range []string{"agentd_route_proxy_forwarded", "agentd_route_proxy_refused", "agentd_route_proxy_upstream_failed"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log has no %s:\n%s", want, logs)
		}
	}
	for _, secret := range []string{"SECRETBEARER", "SECRETQUERY", "SECRETPATH", "SECRETCOOKIE", "SECRETHOST", "Bearer", "code="} {
		if strings.Contains(logs, secret) {
			t.Errorf("log contains %q:\n%s", secret, logs)
		}
	}
}

func TestRefusalLogRateLimited(t *testing.T) {
	up := echoUpstream(t)
	_, port, _ := net.SplitHostPort(hostOf(t, up.URL))
	h := start(t, storeWith(t, allowlist.Route{RouteName: "crm", Upstream: up.URL}), nil)
	for range 5 {
		h.get("10.0.0.99:"+port, "/", nil)
	}
	if n := strings.Count(h.logs.String(), "agentd_route_proxy_refused"); n != 1 {
		t.Fatalf("%d refusal lines for 5 refusals in one window", n)
	}
	if h.rep.count(OutcomeRefused+"/"+ReasonUnlistedHost) != 5 {
		t.Fatalf("counts = %v", h.rep.counts)
	}
}

func TestServingReported(t *testing.T) {
	rep := &fakeReporter{}
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(ln, Config{Routes: &mutableSource{}, Reporter: rep})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rep.mu.Lock()
		n := len(rep.serving)
		rep.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(rep.serving) != "[true false]" {
		t.Fatalf("serving = %v", rep.serving)
	}
}

// TestRouteBackToProxyEquivalentHostsRefused: every spelling of this host
// on the proxy's port is the proxy itself.
func TestRouteBackToProxyEquivalentHostsRefused(t *testing.T) {
	src := &mutableSource{}
	h := start(t, src, nil)
	_, port, err := net.SplitHostPort(h.addr)
	if err != nil {
		t.Fatal(err)
	}
	for i, host := range []string{
		"localhost", "LOCALHOST", "LocalHost", "localhost.", "LOCALHOST.",
		"proxy.localhost", "a.b.LOCALHOST.",
		"127.0.0.1", "127.0.0.2", "0.0.0.0", "[::1]", "[::]", "[::ffff:127.0.0.1]", "[0:0:0:0:0:0:0:1]",
	} {
		authority := host + ":" + port
		src.set(allowlist.View{Routes: []allowlist.Route{{RouteName: "self", Upstream: "http://" + authority}}, SyncedAt: time.Now(), Version: uint64(i + 1)})
		before := h.rep.count(OutcomeRefused + "/" + ReasonLoop)
		if res := h.get(authority, "/", nil); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d", authority, res.StatusCode)
		}
		if h.rep.count(OutcomeRefused+"/"+ReasonLoop) != before+1 {
			t.Errorf("%s: not refused as a loop (%v)", authority, h.rep.counts)
		}
	}
	if h.rep.count(OutcomeForwarded+"/") != 0 {
		t.Fatalf("a loop was forwarded: %v", h.rep.counts)
	}
}

func TestIsLocalHost(t *testing.T) {
	for _, h := range []string{"localhost", "LOCALHOST.", "x.localhost", "x.y.localhost.", "127.0.0.1", "127.255.0.1", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1"} {
		if !isLocalHost(h) {
			t.Errorf("%q is not local", h)
		}
	}
	for _, h := range []string{"localhost.example", "notlocalhost", "xlocalhost", "10.0.0.1", "192.168.1.1", "::2", "example.com", ""} {
		if isLocalHost(h) {
			t.Errorf("%q is local", h)
		}
	}
}

// TestDialRefusesTheProxyAfterResolution: whatever name the route lists,
// the dial refuses an address that is this proxy once resolved.
func TestDialRefusesTheProxyAfterResolution(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s, err := New(ln, Config{Routes: &mutableSource{}})
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, addr := range []string{ln.Addr().String(), "localhost:" + port, "0.0.0.0:" + port, "[::1]:" + port} {
		ctx := context.WithValue(context.Background(), ctxKey{}, target{dial: addr})
		c, err := s.dial(ctx, "tcp", addr)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, errDialLoop) {
			t.Errorf("dial %s: %v", addr, err)
		}
	}
	// Another port on the same host is not this proxy.
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	ctx := context.WithValue(context.Background(), ctxKey{}, target{dial: up.Addr().String()})
	c, err := s.dial(ctx, "tcp", up.Addr().String())
	if err != nil {
		t.Fatalf("dial another port: %v", err)
	}
	_ = c.Close()
}
