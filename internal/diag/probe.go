package diag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
)

// Reach is one destination's reachability record in
// reachability.verbose.json. It names host names and addresses, including
// the connector network's (the file is "verbose" for that reason).
type Reach struct {
	Label string     `json:"label"`
	Host  string     `json:"host"`
	Port  string     `json:"port"`
	Proxy string     `json:"proxy,omitempty"` // scheme://host:port when the agent uses one
	DNS   *DNSResult `json:"dns,omitempty"`
	TCP   []Connect  `json:"tcp,omitempty"`
	// Untried counts resolved addresses never attempted (connector network
	// endpoints only; see endpointLimits).
	Untried int        `json:"untried,omitempty"`
	UDP     string     `json:"udp,omitempty"`
	TLS     *TLSFacts  `json:"tls,omitempty"`
	HTTP    *HTTPFacts `json:"http,omitempty"`
	Path    *PathStats `json:"path,omitempty"`
	Result  string     `json:"result"`
}

// DNSResult is one name lookup.
type DNSResult struct {
	MS        int64    `json:"ms"`
	Addresses []string `json:"addresses,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Connect is one TCP connection attempt.
type Connect struct {
	Address string `json:"address"`
	MS      int64  `json:"ms"`
	Error   string `json:"error,omitempty"`
}

// TLSFacts describes a TLS handshake, successful or not. Certificate facts
// are read from the certificate the server sent, also when verification
// failed: verification itself is never turned off.
type TLSFacts struct {
	MS          int64      `json:"ms"`
	Version     string     `json:"version,omitempty"`
	CipherSuite string     `json:"cipher_suite,omitempty"`
	Subject     string     `json:"subject,omitempty"`
	Issuer      string     `json:"issuer,omitempty"`
	RootIssuer  string     `json:"root,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	Verified    bool       `json:"verified"`
	Error       string     `json:"error,omitempty"`
	// Inspection is the finding about TLS interception: "" when the chain
	// ends at a well-known public CA.
	Inspection string `json:"inspection,omitempty"`
}

// HTTPFacts is the answer to one unauthenticated GET.
type HTTPFacts struct {
	Status      int    `json:"status"`
	FirstByteMS int64  `json:"first_byte_ms"`
	Keys        *int   `json:"keys,omitempty"` // JWKS only
	DateSkewS   *int64 `json:"date_skew_seconds,omitempty"`
}

// publicCAWords are fragments of the organisation or common name of
// widely trusted public CAs. A verified chain whose root matches none of
// them was most likely issued by a TLS-inspecting proxy or firewall whose
// CA was added to this host's trust store (or by a private CA).
var publicCAWords = []string{
	"Let's Encrypt", "ISRG", "Internet Security Research Group", "Google Trust Services", "GTS Root",
	"DigiCert", "Baltimore", "Sectigo", "COMODO", "USERTrust", "GlobalSign", "Amazon", "Starfield",
	"Microsoft", "Entrust", "GoDaddy", "Go Daddy", "IdenTrust", "SSL.com", "Certum", "Buypass", "Actalis",
	"HARICA", "QuoVadis", "Telia", "SECOM", "SwissSign", "T-Systems", "D-TRUST", "AffirmTrust", "Certainly",
	"Trustwave", "SecureTrust", "XRamp", "Network Solutions", "TWCA", "emSign", "Atos", "Izenpe", "ACCV",
}

func isPublicCA(c *x509.Certificate) bool {
	names := append([]string{c.Subject.CommonName}, c.Subject.Organization...)
	for _, n := range names {
		for _, w := range publicCAWords {
			if strings.Contains(strings.ToLower(n), strings.ToLower(w)) {
				return true
			}
		}
	}
	return false
}

// tlsFromState fills facts from a completed handshake.
func tlsFromState(f *TLSFacts, cs tls.ConnectionState) {
	f.Version = tls.VersionName(cs.Version)
	f.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	f.Verified = len(cs.VerifiedChains) > 0
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		f.Subject, f.Issuer = leaf.Subject.String(), leaf.Issuer.String()
		na := leaf.NotAfter.UTC()
		f.NotAfter = &na
	}
	if f.Verified {
		chain := cs.VerifiedChains[0]
		root := chain[len(chain)-1]
		f.RootIssuer = root.Subject.String()
		if !isPublicCA(root) {
			f.Inspection = "the certificate chain ends at \"" + root.Subject.String() +
				"\", which is not a well-known public CA: a TLS-inspecting proxy or firewall (or a private CA) sits on this path"
		}
	}
}

// tlsFromError fills facts from a failed handshake: the certificate the
// server sent is in the verification error.
func tlsFromError(f *TLSFacts, err error) {
	f.Error = err.Error()
	var cve *tls.CertificateVerificationError
	var leaf *x509.Certificate
	if errors.As(err, &cve) && len(cve.UnverifiedCertificates) > 0 {
		leaf = cve.UnverifiedCertificates[0]
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) && leaf == nil {
		leaf = ua.Cert
	}
	if leaf != nil {
		f.Subject, f.Issuer = leaf.Subject.String(), leaf.Issuer.String()
		na := leaf.NotAfter.UTC()
		f.NotAfter = &na
	}
	if errors.As(err, &ua) {
		f.Inspection = "the server's certificate (issuer \"" + f.Issuer + "\") is not trusted by this host's system roots: " +
			"a TLS-inspecting proxy or firewall most likely replaces it; the agent refuses such connections"
	}
}

// traceRecorder collects one request's httptrace callbacks. The net
// package's Happy Eyeballs dialer calls ConnectStart and ConnectDone from
// concurrent dial goroutines, and a losing dial may still report after the
// request returned, so every field is guarded by mu and each connect is
// timed from its own address's start.
type traceRecorder struct {
	mu        sync.Mutex
	start     time.Time
	dnsStart  time.Time
	tlsStart  time.Time
	connStart map[string]time.Time
	dns       *DNSResult
	tcp       []Connect
	tls       *TLSFacts
	firstByte int64
}

func newTraceRecorder() *traceRecorder {
	return &traceRecorder{start: time.Now(), connStart: map[string]time.Time{}}
}

func (t *traceRecorder) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.dnsStart = time.Now()
		},
		DNSDone: func(i httptrace.DNSDoneInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			d := &DNSResult{MS: time.Since(t.dnsStart).Milliseconds()}
			for _, a := range i.Addrs {
				d.Addresses = append(d.Addresses, a.IP.String())
			}
			if i.Err != nil {
				d.Error = shortNetError(i.Err)
			}
			t.dns = d
		},
		ConnectStart: func(_, addr string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.connStart[addr] = time.Now()
		},
		ConnectDone: func(_, addr string, err error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			c := Connect{Address: addr}
			if s, ok := t.connStart[addr]; ok {
				c.MS = time.Since(s).Milliseconds()
				delete(t.connStart, addr)
			}
			if err != nil {
				c.Error = shortNetError(err)
			}
			t.tcp = append(t.tcp, c)
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.tlsStart = time.Now()
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			tf := &TLSFacts{MS: time.Since(t.tlsStart).Milliseconds()}
			if err != nil {
				tlsFromError(tf, err)
			} else {
				tlsFromState(tf, cs)
			}
			t.tls = tf
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.firstByte = time.Since(t.start).Milliseconds()
		},
	}
}

// copyInto copies what was recorded so far into r and returns the time to
// the first response byte. The slice is copied, so a late callback cannot
// change r.
func (t *traceRecorder) copyInto(r *Reach) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	r.DNS, r.TLS = t.dns, t.tls
	r.TCP = append([]Connect(nil), t.tcp...)
	return t.firstByte
}

// probeHTTPS makes one unauthenticated GET to target the way the agent's
// clients do (same proxy rule, verification on) and times each phase.
func probeHTTPS(ctx context.Context, label, target string, roots *x509.CertPool, jwks bool, now func() time.Time) Reach {
	r := Reach{Label: label}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		r.Result = "invalid URL"
		return r
	}
	r.Host, r.Port = req.URL.Hostname(), req.URL.Port()
	if r.Port == "" {
		r.Port = "443"
	}
	if p, err := egress.ProxyFor(target); err == nil {
		r.Proxy = p
	}
	rec := newTraceRecorder()
	res, err := egress.DiagnosticClient(15*time.Second, roots).Do(req.WithContext(httptrace.WithClientTrace(ctx, rec.trace())))
	// A losing Happy Eyeballs dial can still report after Do returns: take
	// one copy of what was recorded and never read the recorder again.
	firstByte := rec.copyInto(&r)
	tf := r.TLS
	if tf == nil {
		tf = &TLSFacts{}
	}
	if err != nil {
		if r.TLS == nil {
			// A verification error can also surface without the trace
			// callback (for example through a proxy tunnel).
			var cve *tls.CertificateVerificationError
			if errors.As(err, &cve) {
				tlsFromError(tf, err)
				r.TLS = tf
			}
		}
		r.Result = egress.ErrorKind(err)
		return r
	}
	defer res.Body.Close()
	h := &HTTPFacts{Status: res.StatusCode, FirstByteMS: firstByte}
	if d, err := http.ParseTime(res.Header.Get("Date")); err == nil {
		skew := int64(now().Sub(d).Round(time.Second) / time.Second)
		h.DateSkewS = &skew
	}
	if jwks && res.StatusCode == http.StatusOK {
		var doc struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) == nil {
			n := len(doc.Keys)
			h.Keys = &n
		}
	}
	r.HTTP = h
	r.Result = "ok"
	return r
}

// shortNetError keeps an error's text without the URL the http package
// prefixes; DNS and dial errors name only the host and address.
func shortNetError(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "name not found"
		}
		if dnsErr.IsTimeout {
			return "lookup timed out"
		}
		return "lookup failed"
	}
	return egress.ErrorKind(err)
}

// lookupHost is the resolver (a variable for tests).
var lookupHost = net.DefaultResolver.LookupHost

// lookup resolves host with timing.
func lookup(ctx context.Context, host string) *DNSResult {
	start := time.Now()
	if ip := net.ParseIP(host); ip != nil {
		return &DNSResult{Addresses: []string{ip.String()}}
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := lookupHost(lctx, host)
	d := &DNSResult{MS: time.Since(start).Milliseconds(), Addresses: addrs}
	if err != nil {
		d.Error = shortNetError(err)
	}
	return d
}

func dialTimed(ctx context.Context, network, addr string, timeout time.Duration) Connect {
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, network, addr)
	c := Connect{Address: addr, MS: time.Since(start).Milliseconds()}
	if err != nil {
		c.Error = shortNetError(err)
		return c
	}
	_ = conn.Close()
	return c
}

// endpointLimits bounds the TCP attempts of one endpoint probe. Every
// resolved address, up to MaxAddrs, gets an attempt: address i of n left
// gets min(DialMax, remaining budget / n), but never less than DialFloor,
// so a hanging first address cannot use up the time of the later ones and
// the overall budget stretches when needed (to MaxAddrs x DialFloor) rather
// than skip an address. When every address hangs the probe takes about
// max(Budget, MaxAddrs x DialFloor). Addresses beyond MaxAddrs are not
// tried and are reported as such. A variable so tests can shorten it.
var endpointLimits = struct {
	Budget, DialMax, DialFloor time.Duration
	MaxAddrs                   int
}{Budget: 10 * time.Second, DialMax: 5 * time.Second, DialFloor: time.Second, MaxAddrs: 8}

// dialEndpoint makes one timed TCP attempt (a variable for tests).
var dialEndpoint = func(ctx context.Context, addr string, timeout time.Duration) Connect {
	return dialTimed(ctx, "tcp", addr, timeout)
}

// endpointDialTimeout is the time the next of left addresses gets when
// remaining of the budget is left.
func endpointDialTimeout(remaining time.Duration, left int) time.Duration {
	l := endpointLimits
	d := l.DialMax
	if left > 0 {
		d = min(d, remaining/time.Duration(left))
	}
	return max(d, l.DialFloor)
}

// probeEndpoint resolves a connector network endpoint and connects over TCP
// to each address it resolves to, in order, until one accepts, the way a
// dialer given the host name does (timeouts per endpointLimits). Every
// attempt is recorded; addresses never attempted (beyond MaxAddrs, or when
// ctx ends) are counted in Untried. The hop is "ok" when one address
// accepts and "tcp_failed" otherwise. It then opens a UDP socket to the
// address that answered (or the first one), since UDP delivery cannot be
// confirmed without the transport; QUIC is checked by the transport.
func probeEndpoint(ctx context.Context, label, host, port string) Reach {
	r := Reach{Label: label, Host: host, Port: port}
	r.DNS = lookup(ctx, host)
	if r.DNS.Error != "" || len(r.DNS.Addresses) == 0 {
		r.Result = "dns_failed"
		return r
	}
	addrs := r.DNS.Addresses
	if len(addrs) > endpointLimits.MaxAddrs {
		addrs = addrs[:endpointLimits.MaxAddrs]
	}
	deadline := time.Now().Add(endpointLimits.Budget)
	udpAddr := net.JoinHostPort(r.DNS.Addresses[0], port)
	r.Result = "tcp_failed"
	for i, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		addr := net.JoinHostPort(a, port)
		c := dialEndpoint(ctx, addr, endpointDialTimeout(time.Until(deadline), len(addrs)-i))
		r.TCP = append(r.TCP, c)
		if c.Error == "" {
			udpAddr, r.Result = addr, "ok"
			break
		}
	}
	if r.Result != "ok" {
		r.Untried = len(r.DNS.Addresses) - len(r.TCP)
	}
	if conn, err := net.DialTimeout("udp", udpAddr, 3*time.Second); err != nil {
		r.UDP = "socket failed: " + shortNetError(err)
	} else {
		_ = conn.Close()
		r.UDP = "socket ok"
	}
	return r
}

// probeDirectory resolves the directory server, connects to every address
// it resolves to, and runs the TLS (or StartTLS) handshake against each the
// way the bridge does, with the configured CA and server name.
func probeDirectory(ctx context.Context, dc ldapconn.Config) Reach {
	host, port, err := net.SplitHostPort(dc.Address)
	r := Reach{Label: "directory", Host: host, Port: port}
	if err != nil {
		r.Result = "invalid address"
		return r
	}
	r.DNS = lookup(ctx, host)
	if r.DNS.Error != "" || len(r.DNS.Addresses) == 0 {
		r.Result = "dns_failed"
		return r
	}
	r.Result = "tcp_failed"
	for _, a := range r.DNS.Addresses {
		addr := net.JoinHostPort(a, port)
		c := dialTimed(ctx, "tcp", addr, dc.DialTimeout)
		r.TCP = append(r.TCP, c)
		if c.Error != "" {
			continue
		}
		cfg := dc
		cfg.Address = addr
		start := time.Now()
		info, err := ldapconn.ProbeTLS(ctx, cfg)
		tf := &TLSFacts{MS: time.Since(start).Milliseconds()}
		if err != nil {
			tf.Error = err.Error()
			if r.TLS == nil {
				r.TLS = tf
				r.Result = "tls_failed"
			}
			continue
		}
		tf.Version, tf.Subject, tf.Issuer, tf.Verified = info.Version, info.Subject, info.Issuer, true
		na := info.NotAfter.UTC()
		tf.NotAfter = &na
		r.TLS = tf
		r.Result = "ok"
	}
	return r
}

// PathStats is the result of repeated TCP connects to one destination.
type PathStats struct {
	Attempts int    `json:"attempts"`
	Failures int    `json:"failures"`
	MinMS    int64  `json:"min_ms"`
	AvgMS    int64  `json:"avg_ms"`
	MaxMS    int64  `json:"max_ms"`
	Note     string `json:"note,omitempty"`
}

// pathTest connects attempts times (direct, never through a proxy) and
// stops after two consecutive failures. It needs no privilege: it measures
// connection set-up time and failures, not packet loss.
func pathTest(ctx context.Context, addr string, attempts int) *PathStats {
	p := &PathStats{}
	var total int64
	consecutive := 0
	for range attempts {
		c := dialTimed(ctx, "tcp", addr, 2*time.Second)
		p.Attempts++
		if c.Error != "" {
			p.Failures++
			consecutive++
			if consecutive == 2 {
				p.Note = "stopped after two consecutive failures"
				break
			}
			continue
		}
		consecutive = 0
		total += c.MS
		ok := int64(p.Attempts - p.Failures)
		if ok == 1 || c.MS < p.MinMS {
			p.MinMS = c.MS
		}
		p.MaxMS = max(p.MaxMS, c.MS)
		p.AvgMS = total / ok
		time.Sleep(100 * time.Millisecond)
	}
	return p
}

func (p *PathStats) String() string {
	if p.Attempts == p.Failures {
		return fmt.Sprintf("%d of %d connections failed", p.Failures, p.Attempts)
	}
	return fmt.Sprintf("%d connections, %d failed, min/avg/max %d/%d/%d ms", p.Attempts, p.Failures, p.MinMS, p.AvgMS, p.MaxMS)
}
