// Package doctor runs the agent's preflight checks: the connector transport
// needs outbound UDP and TCP 7844 to the connector network endpoints (QUIC
// is required), the agent needs HTTPS to the control plane with a sane
// clock, and an enabled directory bridge needs its issuer JWKS and a
// verified, bindable LDAP connection.
//
// Every check reports a name, a status (ok, warn, fail, skipped), its
// duration, a short detail without secrets, and a one-line hint when it is
// not ok. A failed check does not stop later independent checks; a check
// that depends on a failed one is skipped with the reason.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/accountref"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

// edge is one connector network endpoint. Check names and the default text
// output use the label; the host name is in Detail (JSON and --verbose).
type edge struct{ label, host string }

// edges are the connector network endpoints the transport dials (listed in
// the README under Network requirements).
var edges = []edge{
	{"edge-1", "region1.v2.argotunnel.com"},
	{"edge-2", "region2.v2.argotunnel.com"},
}

const edgePort = "7844"

// Endpoint is one connector network endpoint: its neutral label (used in
// default text output), host name (JSON and verbose output only) and port.
type Endpoint struct{ Label, Host, Port string }

// Endpoints returns the connector network endpoints the transport dials, for
// other diagnostics (diag) that test the same destinations.
func Endpoints() []Endpoint {
	out := make([]Endpoint, 0, len(edges))
	for _, e := range edges {
		out = append(out, Endpoint{Label: e.label, Host: e.host, Port: edgePort})
	}
	return out
}

// Check statuses.
const (
	StatusOK      = "ok"
	StatusWarn    = "warn"
	StatusFail    = "fail"
	StatusSkipped = "skipped"
)

// Clock skew thresholds against the control plane's Date header. The fail
// threshold is the bridge's maximum token lifetime.
const (
	SkewWarn = 30 * time.Second
	SkewFail = reqauth.MaxLifetime
)

// CertExpiryWarn is how close to expiry the directory certificate may be
// before the TLS check warns.
const CertExpiryWarn = 30 * 24 * time.Hour

// Report is the result of one check. OK is false only for a failed check
// (kept for compatibility); Status carries the full verdict.
type Report struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Detail     string `json:"detail"`
	Hint       string `json:"hint,omitempty"`
	// Summary, when set, is Detail without endpoint host names or paths:
	// what the default text output and the console show. JSON and
	// "doctor --verbose" show Detail.
	Summary string `json:"-"`
}

// Text is what a person sees: Detail when verbose (or when there is no
// Summary), else Summary.
func (r Report) Text(verbose bool) string {
	if verbose || r.Summary == "" {
		return r.Detail
	}
	return r.Summary
}

// Failed reports whether r is a failed check. A Report without Status (from
// an older caller) is judged by OK.
func (r Report) Failed() bool {
	if r.Status == "" {
		return !r.OK
	}
	return r.Status == StatusFail
}

// Options selects the checks.
type Options struct {
	// Transport is the transport binary path ("" resolves like run does).
	Transport string
	// TransportSource is where the caller found Transport (a supervisor.Source*
	// value), shown in the check's summary; "" resolves Transport again.
	TransportSource string
	// ControlPlane is the control plane base URL; "" skips its checks.
	ControlPlane string
	// ConnectorID is the enrolled connector, compared with the bridge
	// config's connector_id when both are known.
	ConnectorID string
	// BridgeConfig is the bridge config path; "" skips the bridge checks.
	BridgeConfig string
	// Bridge is an already loaded bridge config, used instead of reading
	// BridgeConfig. The running agent passes its own: the bind password
	// variable was cleared from the environment when it was loaded. With
	// WithSecrets it must come from bridge.LoadConfig.
	Bridge *bridge.Config
	// WithSecrets allows checks that need the bind password (bind and
	// base-DN read). The support bundle runs without it, so the password is
	// never read; those checks are then skipped.
	WithSecrets bool
	// SkipDirectory skips the checks that contact the directory (TCP, TLS,
	// bind, base DN, lockout policy) and reports nothing for them; the
	// bridge config, its issuer's JWKS and the HPKE key are still checked.
	SkipDirectory bool
	// StateDir is the agent's state directory, where the bridge's HPKE key
	// lives; "" skips the key check. Without WithSecrets the key file is
	// only stat-ed, never read.
	StateDir string
	// StatePath is the state file ("" means state.json in StateDir). With
	// StateDir it selects the file-access checks, which read metadata only
	// and never a file's content: the state file, bridge-hpke.key,
	// bridge-account-ref.key, status.token and console.token, and, with a
	// bridge config, the bind password file.
	StatePath string
	// SkipEgress skips the transport and port-7844 checks (tests).
	SkipEgress bool
	// HTTPClient overrides the control plane and JWKS client (tests). Nil
	// uses the agent's proxy-aware client.
	HTTPClient *http.Client
	// OnReport, when set, is called with each check (or group of dependent
	// checks) as soon as it finishes, in the order Run returns them, so a
	// caller can show progress.
	OnReport func(Report)
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Run executes the checks selected by opts in a fixed order.
func Run(ctx context.Context, opts Options) []Report {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	var reports []Report
	add := func(rs ...Report) {
		reports = append(reports, rs...)
		if opts.OnReport != nil {
			for _, r := range rs {
				opts.OnReport(r)
			}
		}
	}
	if !opts.SkipEgress {
		// 1. Transport binary present and new enough (MinTransportVersion).
		add(timed(func() Report { return checkTransport(ctx, opts.Transport, opts.TransportSource) }))
		// 2. TCP 7844 egress to both endpoints (HTTP/2 fallback).
		for _, e := range edges {
			add(timed(func() Report { return checkTCP(e) }))
		}
		// 3. UDP 7844 reachability. A UDP "connect" cannot confirm delivery, so this
		//    check validates the socket can be created and DNS resolves; QUIC itself
		//    is verified by the transport at run time. Reported as advisory.
		for _, e := range edges {
			add(timed(func() Report { return checkUDPAdvisory(e) }))
		}
	}
	add(controlPlaneChecks(ctx, opts)...)
	if opts.StateDir != "" {
		statePath := opts.StatePath
		if statePath == "" {
			statePath = filepath.Join(opts.StateDir, "state.json")
		}
		for _, p := range []string{statePath, filepath.Join(opts.StateDir, credkey.FileName), filepath.Join(opts.StateDir, accountref.FileName), filepath.Join(opts.StateDir, respkey.FileName),
			filepath.Join(opts.StateDir, statusapi.TokenFileName), filepath.Join(opts.StateDir, consoleTokenFileName)} {
			if r, ok := fileAccessReport(filepath.Base(p), p); ok {
				add(r)
			}
		}
	}
	if opts.BridgeConfig != "" || opts.Bridge != nil {
		add(bridgeChecks(ctx, opts)...)
	}
	return reports
}

// consoleTokenFileName is console.TokenFileName (package console imports
// doctor, so the name is repeated here).
const consoleTokenFileName = "console.token"

// fileAccessReport reports who can read or change a secret file, from its
// metadata only (localfile.Inspect never opens it). A missing file is not
// reported (ok false). A file someone other than its owner can use is a
// warning with the exact command that restricts it: chmod on Unix, icacls
// with SIDs on Windows.
func fileAccessReport(label, path string) (Report, bool) {
	name := "file_access:" + label
	start := time.Now()
	acc, err := localfile.Inspect(path)
	r := Report{Name: name, Status: StatusOK}
	switch {
	case err != nil:
		r = Report{Name: name, Status: StatusWarn, Detail: "cannot read its permissions: " + err.Error(),
			Hint: "check the file exists and this account may read its permissions"}
	case !acc.Exists:
		return Report{}, false
	case !acc.OwnerOnly:
		r = Report{Name: name, Status: StatusWarn, Detail: acc.Detail,
			Hint: "make it owner-only: " + acc.Fix}
	default:
		r.Detail = acc.Detail
	}
	r.DurationMS = time.Since(start).Milliseconds()
	return finish(r), true
}

// finish fills Status/OK from either field.
func finish(r Report) Report {
	if r.Status == "" {
		r.Status = StatusOK
		if !r.OK {
			r.Status = StatusFail
		}
	}
	r.OK = r.Status != StatusFail
	if r.Status == StatusOK {
		r.Hint = ""
	}
	return r
}

func timed(f func() Report) Report {
	start := time.Now()
	r := f()
	r.DurationMS = time.Since(start).Milliseconds()
	return finish(r)
}

func skipped(name, why string) Report {
	return finish(Report{Name: name, Status: StatusSkipped, Detail: why})
}

// transportBinary resolves the transport the way run does and says where
// it came from, in words for people.
func transportBinary(path, source string) (supervisor.Binary, string) {
	b := supervisor.Binary{Path: path, Source: source}
	if source == "" || path == "" {
		b = supervisor.Resolve(path, "")
	}
	switch b.Source {
	case supervisor.SourceFlag:
		return b, "from --transport"
	case supervisor.SourceEnvironment:
		return b, "from " + supervisor.EnvTransport
	case supervisor.SourceBundled:
		return b, "bundled beside verifyx-agentd"
	case supervisor.SourceLegacy:
		return b, "from a deprecated setting"
	default:
		return b, "found on PATH"
	}
}

// checkTransport runs the transport's --version and reports only the
// parsed x.y.z version, never the raw line. The binary's path is in Detail
// (JSON and --verbose) only.
func checkTransport(ctx context.Context, path, source string) Report {
	const name = "transport"
	b, where := transportBinary(path, source)
	v, err := supervisor.Version(ctx, b.Path)
	if err != nil {
		summary := "the connector transport (verifyx-transport) was not found beside verifyx-agentd or on PATH"
		if b.Source != supervisor.SourceFallback && b.Source != supervisor.SourcePath {
			summary = "the connector transport " + where + " is not runnable"
		}
		// err is "<ErrTransportNotRunnable> (<short kind>)": keep the kind.
		detail := summary + strings.TrimPrefix(err.Error(), supervisor.ErrTransportNotRunnable.Error())
		if b.Source != supervisor.SourceFallback {
			detail += "; path " + b.Path
		}
		return Report{Name: name, Status: StatusFail, Detail: detail, Summary: summary,
			Hint: "reinstall verifyx-agentd from its release archive, which ships verifyx-transport beside it, or pass --transport / " + supervisor.EnvTransport}
	}
	summary := "version " + v + " (" + where + ")"
	// The PATH fallback is the upstream binary name (source builds only):
	// like the failure branch, its path is not repeated in Detail.
	pathNote := "; path " + b.Path
	if b.Source == supervisor.SourceFallback {
		pathNote = ""
	}
	r := Report{Name: name, Status: StatusOK, Detail: summary + pathNote, Summary: summary}
	if !versionAtLeast(v, MinTransportVersion) {
		r.Status = StatusFail
		r.Summary += "; the connector network requires " + MinTransportVersion + " or later"
		r.Detail = r.Summary + pathNote
		r.Hint = "install the current verifyx-agentd release archive, which ships a supported transport"
	}
	return r
}

// MinTransportVersion is the oldest transport the connector network
// accepts (QUIC over UDP 7844).
const MinTransportVersion = "2025.7.0"

// versionAtLeast reports whether the first x.y.z version found in have is
// >= want.
func versionAtLeast(have, want string) bool {
	var wa, wb, wc int
	if _, err := fmt.Sscanf(want, "%d.%d.%d", &wa, &wb, &wc); err != nil {
		return false
	}
	for _, f := range strings.Fields(have) {
		f = strings.Trim(f, "()")
		var a, b, c int
		if n, err := fmt.Sscanf(f, "%d.%d.%d", &a, &b, &c); n >= 2 && err == nil {
			if a != wa {
				return a > wa
			}
			if b != wb {
				return b > wb
			}
			return c >= wc
		}
	}
	return false
}

// neutral replaces the endpoint's host name with its label, for the
// default text output.
func (e edge) neutral(s string) string { return strings.ReplaceAll(s, e.host, e.label) }

func checkTCP(e edge) Report {
	name := "tunnel_tcp:" + e.label
	addr := net.JoinHostPort(e.host, edgePort)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return Report{Name: name, OK: false, Detail: addr + ": " + err.Error(), Summary: e.neutral(err.Error()),
			Hint: "allow outbound TCP 7844 to the connector network endpoints (README, Network requirements)"}
	}
	_ = conn.Close()
	return Report{Name: name, OK: true, Detail: "reachable: " + addr, Summary: "reachable"}
}

func checkUDPAdvisory(e edge) Report {
	name := "tunnel_udp:" + e.label
	addr := net.JoinHostPort(e.host, edgePort)
	conn, err := net.DialTimeout("udp", addr, 3*time.Second)
	if err != nil {
		return Report{Name: name, OK: false, Detail: addr + ": " + err.Error(), Summary: e.neutral(err.Error()),
			Hint: "allow outbound UDP 7844 to the connector network endpoints (QUIC is required; README, Network requirements)"}
	}
	_ = conn.Close()
	const ok = "socket ok (QUIC delivery is verified by the transport at run time)"
	return Report{Name: name, OK: true, Detail: ok + ": " + addr, Summary: ok}
}

// httpClient is opts.HTTPClient or the agent's client, never following
// redirects.
func httpClient(opts Options, timeout time.Duration) *http.Client {
	c := egress.Client(timeout)
	if opts.HTTPClient != nil {
		cp := *opts.HTTPClient
		c = &cp
		if c.Timeout == 0 {
			c.Timeout = timeout
		}
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// proxyReport says which proxy (if any) the agent's HTTP clients would use
// for target, without proxy credentials.
func proxyReport(name, target string) Report {
	return timed(func() Report {
		p, err := egress.ProxyFor(target)
		switch {
		case err != nil:
			return Report{Name: name, Status: StatusWarn, Detail: err.Error(),
				Hint: "fix HTTPS_PROXY / HTTP_PROXY / NO_PROXY"}
		case p == "":
			return Report{Name: name, Status: StatusOK, Detail: "direct (no proxy applies)"}
		default:
			return Report{Name: name, Status: StatusOK, Detail: "via proxy " + p}
		}
	})
}

// innerError drops *url.Error's "Get \"<url>\":" prefix so details carry no
// URL.
func innerError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

func controlPlaneChecks(ctx context.Context, opts Options) []Report {
	const (
		nameHTTPS = "control_plane_https"
		nameClock = "clock_skew"
		nameProxy = "proxy:control_plane"
	)
	if opts.ControlPlane == "" {
		why := "no control plane URL (enroll first, or pass --control-plane)"
		return []Report{skipped(nameHTTPS, why), skipped(nameClock, why), skipped(nameProxy, why)}
	}
	u, err := url.Parse(opts.ControlPlane)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		bad := finish(Report{Name: nameHTTPS, Status: StatusFail, Detail: "control plane URL is not a valid http(s) URL",
			Hint: "re-enroll with --control-plane https://<host>"})
		return []Report{bad, skipped(nameClock, "control plane URL is invalid"), skipped(nameProxy, "control plane URL is invalid")}
	}
	target := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
	proxy := proxyReport(nameProxy, target)

	var serverDate time.Time
	var sentAt time.Time
	https := timed(func() Report {
		// An unauthenticated GET of the base URL: any HTTP status proves
		// reachability and TLS; no credential is sent.
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
		if err != nil {
			return Report{Name: nameHTTPS, Status: StatusFail, Detail: "cannot build request"}
		}
		sentAt = opts.Now()
		res, err := httpClient(opts, 15*time.Second).Do(req)
		if err != nil {
			return Report{Name: nameHTTPS, Status: StatusFail,
				Detail: egress.ErrorKind(err) + ": " + innerError(err),
				Hint:   "allow outbound HTTPS to " + u.Hostname() + "; a TLS-inspecting proxy breaks the agent"}
		}
		defer res.Body.Close()
		if d, err := http.ParseTime(res.Header.Get("Date")); err == nil {
			serverDate = d
		}
		if res.TLS == nil {
			return Report{Name: nameHTTPS, Status: StatusWarn,
				Detail: fmt.Sprintf("HTTP %d from %s without TLS", res.StatusCode, u.Host),
				Hint:   "use an https:// control plane URL"}
		}
		return Report{Name: nameHTTPS, Status: StatusOK,
			Detail: fmt.Sprintf("HTTP %d from %s over %s", res.StatusCode, u.Host, tlsVersion(res.TLS.Version))}
	})

	var clock Report
	switch {
	case https.Status == StatusFail:
		clock = skipped(nameClock, "control plane unreachable")
	case serverDate.IsZero():
		clock = finish(Report{Name: nameClock, Status: StatusWarn, Detail: "the control plane sent no Date header",
			Hint: "check the host clock against an NTP source"})
	default:
		clock = finish(clockReport(nameClock, sentAt, serverDate))
	}
	if opts.StateDir != "" {
		if agent, ok := runningAgentSkew(ctx, opts.StateDir); ok {
			clock.Detail += "; " + agent
		}
	}
	return []Report{https, clock, proxy}
}

func clockReport(name string, local, server time.Time) Report {
	skew := local.Sub(server)
	abs := skew
	if abs < 0 {
		abs = -abs
	}
	dir := "ahead of"
	if skew < 0 {
		dir = "behind"
	}
	detail := fmt.Sprintf("local clock is %s %s the control plane", abs.Truncate(time.Second), dir)
	switch {
	case abs > SkewFail:
		return Report{Name: name, Status: StatusFail, Detail: detail,
			Hint: "synchronise the clock (NTP): bridge tokens live at most 120 s"}
	case abs > SkewWarn:
		return Report{Name: name, Status: StatusWarn, Detail: detail,
			Hint: "synchronise the clock (NTP); skew above 30 s can reject bridge tokens"}
	default:
		return Report{Name: name, Status: StatusOK, Detail: detail}
	}
}

func tlsVersion(v uint16) string {
	switch v {
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}

func bridgeChecks(ctx context.Context, opts Options) []Report {
	const (
		nameConfig  = "bridge_config"
		nameProxy   = "proxy:jwks"
		nameJWKS    = "bridge_jwks"
		nameTCP     = "ldap_tcp"
		nameTLS     = "ldap_tls"
		nameBind    = "ldap_bind"
		nameBase    = "ldap_base_dn"
		nameLockout = "ldap_lockout_policy"
	)
	var cfg *bridge.Config
	cfgReport := timed(func() Report {
		var err error
		switch {
		case opts.Bridge != nil:
			cfg = opts.Bridge
		case opts.WithSecrets:
			cfg, err = bridge.LoadConfig(opts.BridgeConfig)
		default:
			cfg, err = bridge.LoadConfigWithoutSecrets(opts.BridgeConfig)
		}
		if err != nil {
			return Report{Name: nameConfig, Status: StatusFail, Detail: err.Error(),
				Hint: "fix the bridge config file named by --bridge-config / VERIFYX_BRIDGE_CONFIG"}
		}
		if opts.ConnectorID != "" && cfg.ConnectorID != opts.ConnectorID {
			return Report{Name: nameConfig, Status: StatusFail, Detail: "connector_id does not match the enrolled connector",
				Hint: "set connector_id to the enrolled connector's id"}
		}
		detail := fmt.Sprintf("valid; listen %s, ldap %s to %s", cfg.Listen, cfg.LDAP.TLSMode(), cfg.LDAP.EffectiveServerName())
		if !opts.WithSecrets {
			detail += " (bind password not read)"
		}
		if dropped := cfg.DroppedSecretAttributes(); len(dropped) > 0 {
			return Report{Name: nameConfig, Status: StatusWarn,
				Detail: detail + fmt.Sprintf("; %d secret-bearing attribute(s) dropped from ldap.allowed_attributes and never returned: %s",
					len(dropped), strings.Join(dropped, ", ")),
				Hint: "remove these names from ldap.allowed_attributes; the bridge never returns or filters on secret-bearing attributes"}
		}
		return Report{Name: nameConfig, Status: StatusOK, Detail: detail}
	})
	if cfgReport.Status == StatusFail {
		why := "bridge config is invalid"
		return []Report{cfgReport, skipped(nameProxy, why), skipped(nameJWKS, why), skipped(nameTCP, why),
			skipped(nameTLS, why), skipped(nameBind, why), skipped(nameBase, why), skipped(nameLockout, why)}
	}
	reports := []Report{cfgReport}
	if cfg.LDAP.BindPasswordFile != "" {
		if r, ok := fileAccessReport("bind_password_file", cfg.LDAP.BindPasswordFile); ok {
			reports = append(reports, r)
		}
	}
	if opts.StateDir != "" {
		reports = append(reports, timed(func() Report { return hpkeKeyCheck(opts, cfg) }))
	}
	reports = append(reports, proxyReport(nameProxy, cfg.Issuer))

	reports = append(reports, timed(func() Report {
		jctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		n, err := reqauth.FetchJWKS(jctx, cfg.Issuer, httpClient(opts, 5*time.Second))
		if err != nil {
			return Report{Name: nameJWKS, Status: StatusFail, Detail: egress.ErrorKind(err) + ": " + innerError(err),
				Hint: "allow outbound HTTPS to the tenant issuer; the bridge denies every request without its keys"}
		}
		host := cfg.Issuer
		if u, err := url.Parse(cfg.Issuer); err == nil {
			host = u.Host
		}
		return Report{Name: nameJWKS, Status: StatusOK, Detail: fmt.Sprintf("%d ES256 key(s) from %s", n, host)}
	}))

	if opts.SkipDirectory {
		return reports
	}
	dc := cfg.DirectoryConfig(slog.New(slog.DiscardHandler))
	tcp := timed(func() Report {
		d := net.Dialer{Timeout: dc.DialTimeout}
		conn, err := d.DialContext(ctx, "tcp", dc.Address)
		if err != nil {
			return Report{Name: nameTCP, Status: StatusFail, Detail: egress.ErrorKind(err) + ": " + err.Error(),
				Hint: "allow TCP from this host to the directory (proxies are not used for LDAP)"}
		}
		_ = conn.Close()
		return Report{Name: nameTCP, Status: StatusOK, Detail: "connected to " + dc.Address}
	})
	reports = append(reports, tcp)
	if tcp.Status == StatusFail {
		return append(reports, skipped(nameTLS, "no TCP connection"), skipped(nameBind, "no TCP connection"),
			skipped(nameBase, "no TCP connection"), skipped(nameLockout, "no TCP connection"))
	}

	tlsCheck := timed(func() Report {
		info, err := ldapconn.ProbeTLS(ctx, dc)
		if err != nil {
			return Report{Name: nameTLS, Status: StatusFail, Detail: innerError(err),
				Hint: "check ldap.ca_file and ldap.server_name match the directory certificate"}
		}
		left := info.NotAfter.Sub(opts.Now())
		detail := fmt.Sprintf("%s; subject %q, issuer %q, expires %s (%d days)", info.Version, info.Subject, info.Issuer,
			info.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24))
		if left < CertExpiryWarn {
			return Report{Name: nameTLS, Status: StatusWarn, Detail: detail,
				Hint: "renew the directory certificate before it expires"}
		}
		return Report{Name: nameTLS, Status: StatusOK, Detail: detail}
	})
	reports = append(reports, tlsCheck)
	switch {
	case tlsCheck.Status == StatusFail:
		return append(reports, skipped(nameBind, "TLS handshake failed"), skipped(nameBase, "TLS handshake failed"), skipped(nameLockout, "TLS handshake failed"))
	case !opts.WithSecrets:
		why := "not run without the bind password (support bundle)"
		return append(reports, skipped(nameBind, why), skipped(nameBase, why), skipped(nameLockout, why))
	}

	var bindErr, readErr error
	bind := timed(func() Report {
		dc.ConnectAttempts = 1
		client, err := ldapconn.New(dc)
		if err != nil {
			bindErr = err
			return Report{Name: nameBind, Status: StatusFail, Detail: err.Error()}
		}
		defer client.Close()
		err = client.ReadBase(ctx, cfg.LDAP.BaseDN)
		switch {
		case err == nil, errors.Is(err, ldapconn.ErrSearchFailed):
			readErr = err
			return Report{Name: nameBind, Status: StatusOK, Detail: "service account bind accepted"}
		case errors.Is(err, ldapconn.ErrBindFailed):
			bindErr = err
			return Report{Name: nameBind, Status: StatusFail, Detail: "the directory rejected the service account credentials",
				Hint: "check ldap.bind_dn and the bind password; the bridge never retries a rejected bind"}
		default:
			bindErr = err
			return Report{Name: nameBind, Status: StatusFail, Detail: "directory unavailable during bind",
				Hint: "check the directory is up and accepts binds over TLS"}
		}
	})
	reports = append(reports, bind)
	if bindErr != nil {
		return append(reports, skipped(nameBase, "bind failed"), skipped(nameLockout, "bind failed"))
	}
	reports = append(reports, finish(func() Report {
		if readErr != nil {
			return Report{Name: nameBase, Status: StatusFail, Detail: "the base DN could not be read",
				Hint: "check ldap.base_dn exists and the service account may read it"}
		}
		return Report{Name: nameBase, Status: StatusOK, Detail: "base DN readable"}
	}()))
	return append(reports, timed(func() Report { return lockoutPolicyCheck(ctx, cfg, dc) }))
}

// lockoutPolicyCheck reads the directory's lockout policy the way the
// bridge does and reports the failure budget the bridge will apply: a
// warning when it reduces auth.max_failures (the directory would otherwise
// lock the account first) or when the policy cannot be read.
func lockoutPolicyCheck(ctx context.Context, cfg *bridge.Config, dc ldapconn.Config) Report {
	const name = "ldap_lockout_policy"
	dc.ConnectAttempts = 1
	client, err := ldapconn.New(dc)
	if err != nil {
		return Report{Name: name, Status: StatusWarn, Detail: err.Error()}
	}
	defer client.Close()
	sess, err := client.OpenSession(ctx)
	if err != nil {
		return Report{Name: name, Status: StatusWarn, Detail: "could not connect to read the lockout policy",
			Hint: "the bridge applies auth.max_failures as configured until it can read the policy"}
	}
	defer sess.Close()
	p, state, err := bridge.ReadLockoutPolicy(ctx, cfg, sess)
	v := cfg.VerifySettings()
	b := cfg.EffectiveBudget(p)
	budget := fmt.Sprintf("bridge max_failures %d, cool-down %s", b.MaxFailures, b.Cooldown)
	switch {
	case err != nil:
		return Report{Name: name, Status: StatusWarn, Detail: "could not read the rootDSE: " + innerError(err),
			Hint: "the bridge applies auth.max_failures as configured until it can read the policy"}
	case state == bridge.PolicyNotAD:
		return Report{Name: name, Status: StatusOK, Detail: "not Active Directory; " + budget + " as configured (keep it below the directory's lockout threshold)"}
	case state == bridge.PolicyUnreadable:
		return Report{Name: name, Status: StatusWarn,
			Detail: "the domain lockout policy (lockoutThreshold on the domain head) could not be read; " + budget + " as configured",
			Hint:   "let the service account read lockoutThreshold and lockoutDuration on the domain object, or set auth.max_failures at least 2 below the domain's lockout threshold"}
	case p.Threshold == 0:
		return Report{Name: name, Status: StatusOK, Detail: "the domain has no lockout threshold; " + budget}
	}
	detail := fmt.Sprintf("the domain locks an account after %d wrong passwords for %s; %s", p.Threshold, lockDuration(p.Duration), budget)
	if b.MaxFailures < v.MaxFailures {
		return Report{Name: name, Status: StatusWarn, Detail: detail + fmt.Sprintf(" (reduced from the configured %d)", v.MaxFailures),
			Hint: fmt.Sprintf("set auth.max_failures to %d or less to match; fine-grained password policies the service account can read are applied per user", b.MaxFailures)}
	}
	return Report{Name: name, Status: StatusOK, Detail: detail}
}

func lockDuration(d time.Duration) string {
	if d == 0 {
		return "until an administrator unlocks it"
	}
	return d.String()
}

// hpkeKeyCheck reports the bridge's password-encryption key. With secrets
// it loads the key (kid and age); without, it only checks that the file
// exists with owner-only permissions and never reads it.
func hpkeKeyCheck(opts Options, cfg *bridge.Config) Report {
	const name = "bridge_hpke_key"
	path := filepath.Join(opts.StateDir, credkey.FileName)
	if !opts.WithSecrets {
		exists, err := credkey.Stat(path)
		switch {
		case err != nil:
			return Report{Name: name, Status: StatusFail, Detail: err.Error(),
				Hint: "the bridge refuses this key: make " + credkey.FileName + " owner-only (see file_access), then rotate it with \"verifyx-agentd bridge key rotate\""}
		case !exists:
			return Report{Name: name, Status: StatusWarn, Detail: "no key yet",
				Hint: "it is created when the agent starts with the bridge, or by \"verifyx-agentd bridge key rotate\""}
		}
		return Report{Name: name, Status: StatusOK, Detail: "present and owner-only (not read)"}
	}
	ring, err := credkey.Load(path, credkey.Options{Grace: time.Duration(cfg.HPKE.PreviousKeyGrace), Now: opts.Now})
	switch {
	case errors.Is(err, credkey.ErrNoKey):
		return Report{Name: name, Status: StatusWarn, Detail: "no key yet",
			Hint: "it is created when the agent starts with the bridge, or by \"verifyx-agentd bridge key rotate\""}
	case err != nil:
		return Report{Name: name, Status: StatusFail, Detail: err.Error(),
			Hint: "the bridge cannot open passwords; fix the file or run \"verifyx-agentd bridge key rotate\""}
	}
	k := ring.Current()
	return Report{Name: name, Status: StatusOK, Detail: fmt.Sprintf("kid %s, created %s (%d days ago)",
		k.KID, k.CreatedAt.UTC().Format(time.RFC3339), int(opts.Now().Sub(k.CreatedAt).Hours()/24))}
}

// runningAgentSkew describes the clock skew the running agent measured from
// its own heartbeats, read (like "status") from its status listener with
// status.token. ok is false when no agent answers or it has no measurement.
func runningAgentSkew(ctx context.Context, stateDir string) (string, bool) {
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	snap, err := statusapi.NewClient(creds).Snapshot(ctx)
	if err != nil || snap.ControlPlane.ClockSkewSeconds == nil {
		return "", false
	}
	s := *snap.ControlPlane.ClockSkewSeconds
	switch {
	case s > 0:
		return fmt.Sprintf("the running agent measured its clock %ds ahead of the control plane", s), true
	case s < 0:
		return fmt.Sprintf("the running agent measured its clock %ds behind the control plane", -s), true
	default:
		return "the running agent measured no skew", true
	}
}
