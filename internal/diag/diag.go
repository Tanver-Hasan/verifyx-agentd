// Package diag is "verifyx-agentd diag": one command an operator runs on
// the host to test every hop the agent depends on and to collect what
// support needs into one archive, with a readable summary.
//
// It builds on the other diagnostics rather than repeating them: doctor's
// checks (with the bind password, like "doctor --bridge-config", so the
// service account bind is tested; the password is held in memory only),
// the support bundle's files (bundle.Collect: status, events, redacted
// bridge config, environment), the status listener (snapshot, events,
// live capture) and status.ExplainIn for the likely cause.
//
// Redaction is by allow-list, as in package bundle: every file is built
// from named fields, nothing is copied and then stripped. The archive never
// holds the transport or agent credential, the bind password, the HPKE
// private key, the status or console token, a one-time code, a proxy
// credential, or directory user data (no user DNs, login names or
// attribute values; the bind DN and base DN are "set"). It does hold host
// names and addresses of this host, the directory server and the
// connector network (the last only in reachability.verbose.json and
// doctor.json), because support needs them to troubleshoot.
package diag

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

// Defaults and bounds.
const (
	DefaultDuration = 15 * time.Second
	MaxDuration     = 60 * time.Second
	pathAttempts    = 5
	lowDiskMB       = 200
)

// Options configures a run.
type Options struct {
	Version string
	// StatePath is the state file; it need not exist ("not enrolled").
	StatePath string
	// ControlPlane is used when the state file does not name one.
	ControlPlane    string
	BridgeConfig    string
	Transport       string
	TransportSource string
	// Quick skips the path test; NoDirectory skips every test that contacts
	// the directory (and the service account bind); the bridge config,
	// issuer JWKS and HPKE key checks still run.
	Quick       bool
	NoDirectory bool
	// Duration is the live capture window (DefaultDuration when 0; at most
	// MaxDuration).
	Duration time.Duration
	// Flags are the command-line flags as given, for the manifest. The
	// caller passes only non-secret flags (diag has no secret flag).
	Flags map[string]string
	// Progress, when set, receives every step as it finishes.
	Progress func(doctor.Report)

	// Test seams.
	Doctor       doctor.Options    // SkipEgress, HTTPClient
	Endpoints    []doctor.Endpoint // nil: doctor.Endpoints()
	RootCAs      *x509.CertPool    // nil: the system roots
	PathAttempts int
	Now          func() time.Time
}

// Cause is the single most likely cause, in plain words.
type Cause struct {
	Hop     string `json:"hop"`
	Summary string `json:"summary"`
	Action  string `json:"action"`
	// Source says where it came from: "running agent" (its own reason
	// codes) or the name of the first failed check.
	Source string `json:"source"`
}

// Result is a completed run.
type Result struct {
	Started, Finished time.Time
	Steps             []doctor.Report
	Cause             Cause
	Enrolled          bool
	AgentRunning      bool
	TracerouteHint    string
	// Entries are the archive's files except summary.* and manifest.json,
	// which Archive adds.
	Entries []bundle.Entry
	flags   map[string]string
	version string
}

// Counts returns how many steps had each status.
func (r *Result) Counts() (ok, warn, fail, skipped int) {
	for _, s := range r.Steps {
		switch {
		case s.Failed():
			fail++
		case s.Status == doctor.StatusWarn:
			warn++
		case s.Status == doctor.StatusSkipped:
			skipped++
		default:
			ok++
		}
	}
	return
}

// Failed reports whether any step failed.
func (r *Result) Failed() bool {
	_, _, f, _ := r.Counts()
	return f > 0
}

// Run tests every hop and collects the archive's files. Every network step
// fails gracefully; nothing here returns an error.
func Run(ctx context.Context, opts Options) *Result {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	if opts.Duration <= 0 {
		opts.Duration = DefaultDuration
	}
	opts.Duration = min(opts.Duration, MaxDuration)
	if opts.PathAttempts <= 0 {
		opts.PathAttempts = pathAttempts
	}
	if opts.Endpoints == nil {
		opts.Endpoints = doctor.Endpoints()
	}
	if opts.Transport == "" {
		b := supervisor.Resolve("", "")
		opts.Transport, opts.TransportSource = b.Path, b.Source
	}
	res := &Result{Started: now().UTC(), flags: opts.Flags, version: opts.Version}
	add := func(r doctor.Report) {
		if r.Status == "" {
			r.Status = doctor.StatusOK
		}
		r.OK = r.Status != doctor.StatusFail
		res.Steps = append(res.Steps, r)
		if opts.Progress != nil {
			opts.Progress(r)
		}
	}
	timed := func(f func() doctor.Report) {
		start := time.Now()
		r := f()
		r.DurationMS = time.Since(start).Milliseconds()
		add(r)
	}
	files := map[string]any{}

	// 1. Enrollment.
	stateDir := ""
	var pub *config.Public
	timed(func() doctor.Report {
		if opts.StatePath == "" {
			return doctor.Report{Name: "state", Status: doctor.StatusWarn, Detail: "no state file path",
				Hint: "pass --state, or enroll with \"verifyx-agentd enroll\""}
		}
		stateDir = filepath.Dir(opts.StatePath)
		p, err := config.LoadPublic(opts.StatePath)
		if err != nil {
			return doctor.Report{Name: "state", Status: doctor.StatusWarn,
				Detail:  "not enrolled: no readable state file at " + opts.StatePath,
				Summary: "not enrolled: no readable state file",
				Hint:    "enroll with \"verifyx-agentd enroll\", or pass the --state the agent uses"}
		}
		pub = p
		res.Enrolled = true
		return doctor.Report{Name: "state", Detail: "enrolled as connector " + p.ConnectorID}
	})
	controlPlane := opts.ControlPlane
	connectorID := ""
	if pub != nil {
		controlPlane, connectorID = pub.ControlPlane, pub.ConnectorID
	}

	// 2. The running agent.
	client, snap := agentClient(ctx, stateDir)
	timed(func() doctor.Report {
		if snap == nil {
			return doctor.Report{Name: "agent", Status: doctor.StatusWarn,
				Detail: "no running agent answered (not started, or its status listener is off)",
				Hint:   "start the agent and run diag again to include its live state"}
		}
		res.AgentRunning = true
		d := "running, overall " + snap.Overall.State
		if len(snap.Overall.Reasons) > 0 {
			d += " (" + strings.Join(snap.Overall.Reasons, ", ") + ")"
		}
		return doctor.Report{Name: "agent", Detail: d}
	})

	// 3. System and network configuration.
	var sys System
	timed(func() doctor.Report {
		sys = collectSystem(opts.Version, opts.Transport, opts.TransportSource, stateDir, now())
		d := fmt.Sprintf("%s (%s), %s, %d CPU(s)", sys.OSVersion, sys.Kernel, sys.Arch, sys.CPUs)
		if sys.MemoryAvailMB != nil {
			d += fmt.Sprintf(", %d MB memory free", *sys.MemoryAvailMB)
		}
		r := doctor.Report{Name: "system", Detail: d}
		if sys.StateVolumeMB != nil {
			r.Detail += fmt.Sprintf(", %d MB free for the state directory", *sys.StateVolumeMB)
			if *sys.StateVolumeMB < lowDiskMB {
				r.Status, r.Hint = doctor.StatusWarn, "free disk space on the state directory's volume"
			}
		}
		return r
	})
	files["system.json"] = sys
	var netw Network
	timed(func() doctor.Report {
		netw = collectNetwork()
		up := 0
		for _, i := range netw.Interfaces {
			if i.Up && !i.Loopback {
				up++
			}
		}
		proxy := "none"
		for _, p := range netw.Proxy {
			if p.Set && !strings.EqualFold(p.Name, "NO_PROXY") {
				proxy = p.Value
				break
			}
		}
		r := doctor.Report{Name: "network", Detail: fmt.Sprintf("%d interface(s) up; proxy %s", up, proxy)}
		if up == 0 {
			r.Status, r.Hint = doctor.StatusWarn, "no network interface is up besides loopback"
		}
		return r
	})
	files["network.json"] = netw

	// 4. doctor's checks, shown as they finish.
	d := opts.Doctor
	d.Transport, d.TransportSource = opts.Transport, opts.TransportSource
	d.ControlPlane, d.ConnectorID = controlPlane, connectorID
	if stateDir != "" {
		d.StateDir, d.StatePath = stateDir, opts.StatePath
	}
	if opts.BridgeConfig != "" {
		// --no-directory keeps the config, issuer and HPKE key checks; it
		// skips only what contacts the directory, so the bind password is
		// not needed (the key file is then stat-ed, not read).
		d.BridgeConfig = opts.BridgeConfig
		d.WithSecrets = !opts.NoDirectory
		d.SkipDirectory = opts.NoDirectory
	}
	d.OnReport = add
	reports := doctor.Run(ctx, d)

	// 5. Reachability of every destination, with timings.
	var reach []Reach
	for _, e := range opts.Endpoints {
		timed(func() doctor.Report {
			r := probeEndpoint(ctx, e.Label, e.Host, e.Port)
			reach = append(reach, r)
			return endpointStep(r)
		})
	}
	if controlPlane != "" {
		timed(func() doctor.Report {
			r := probeHTTPS(ctx, "control_plane", strings.TrimSuffix(controlPlane, "/")+"/", opts.RootCAs, false, now)
			reach = append(reach, r)
			return httpsStep("reach:control_plane", r)
		})
	} else {
		add(doctor.Report{Name: "reach:control_plane", Status: doctor.StatusSkipped, Detail: "no control plane URL (not enrolled)"})
	}
	var dirAddr string
	if opts.BridgeConfig != "" {
		cfg, err := bridge.LoadConfigWithoutSecrets(opts.BridgeConfig)
		if err != nil {
			add(doctor.Report{Name: "reach:issuer", Status: doctor.StatusSkipped, Detail: "bridge config is invalid"})
		} else {
			timed(func() doctor.Report {
				r := probeHTTPS(ctx, "issuer", strings.TrimSuffix(cfg.Issuer, "/")+reqauth.JWKSPath, opts.RootCAs, true, now)
				reach = append(reach, r)
				return httpsStep("reach:issuer", r)
			})
			if opts.NoDirectory {
				add(doctor.Report{Name: "reach:directory", Status: doctor.StatusSkipped, Detail: "skipped (--no-directory)"})
			} else {
				dc := cfg.DirectoryConfig(slog.New(slog.DiscardHandler))
				dirAddr = dc.Address
				timed(func() doctor.Report {
					r := probeDirectory(ctx, dc)
					reach = append(reach, r)
					return directoryStep(r)
				})
			}
		}
	}

	// 6. Path test: repeated connects (no privileges, no ICMP).
	if opts.Quick {
		add(doctor.Report{Name: "path", Status: doctor.StatusSkipped, Detail: "skipped (--quick)"})
	} else {
		for i := range reach {
			r := &reach[i]
			if r.DNS != nil && (r.DNS.Error != "" || len(r.DNS.Addresses) == 0) {
				continue
			}
			addr := net.JoinHostPort(r.Host, r.Port)
			if r.Label == "directory" && dirAddr != "" {
				addr = dirAddr
			}
			timed(func() doctor.Report {
				r.Path = pathTest(ctx, addr, opts.PathAttempts)
				return pathStep(*r)
			})
		}
	}
	res.TracerouteHint = tracerouteHint(controlPlaneHost(controlPlane))
	files["reachability.verbose.json"] = map[string]any{
		"destinations": reach,
		"traceroute":   tracerouteCommands(reach),
		"note":         "Host names and addresses of the connector network, the control plane, the issuer and the directory server.",
	}

	// 7. Time.
	var cpReach *Reach
	for i := range reach {
		if reach[i].Label == "control_plane" {
			cpReach = &reach[i]
		}
	}
	files["time.json"] = timeFacts(now(), cpReach, reports, snap)

	// 8. Agent state and live capture.
	if stateDir != "" {
		files["agent/routes.json"] = routeList(stateDir)
	}
	if snap != nil {
		files["agent/health-report.json"] = map[string]any{
			"note":   "the health report built from the current snapshot by the mapping the heartbeat uses (the transport version tag is omitted; see status.json)",
			"health": healthReport(*snap),
		}
		timed(func() doctor.Report {
			cp := liveCapture(ctx, client, opts.Duration, snap)
			files["agent/live-capture.json"] = cp
			r := doctor.Report{Name: "live_capture",
				Detail: fmt.Sprintf("%d sample(s) over %s, %d state change(s)", len(cp.Samples), opts.Duration, len(cp.Changes))}
			if len(cp.Changes) > 0 {
				r.Status, r.Hint = doctor.StatusWarn, "the state changed during the capture: see agent/live-capture.json"
			}
			return r
		})
	} else {
		add(doctor.Report{Name: "live_capture", Status: doctor.StatusSkipped, Detail: "no running agent"})
	}

	// 9. Service context.
	timed(func() doctor.Report {
		s := collectService(ctx)
		files["service.json"] = s
		if !s.Collected {
			return doctor.Report{Name: "service", Status: doctor.StatusSkipped, Detail: s.Note}
		}
		d := s.Manager
		if len(s.UnitFiles) > 0 {
			d += " unit installed"
		} else {
			d += " unit not found"
		}
		if v := s.State["ActiveState"]; v != "" {
			d += ", " + v + " (" + s.State["SubState"] + ")"
		}
		return doctor.Report{Name: "service", Detail: d}
	})

	// The support bundle's files, with the checks already run.
	res.Entries = bundle.Collect(ctx, bundle.Options{
		Version: opts.Version, StatePath: opts.StatePath, BridgeConfig: opts.BridgeConfig,
		Transport: opts.Transport, TransportSource: opts.TransportSource, Reports: reports, Now: now,
	})
	for _, name := range diagFileOrder {
		if v, ok := files[name]; ok {
			res.Entries = append(res.Entries, bundle.Entry{Name: name, Content: jsonDoc(v)})
		}
	}
	res.Cause = likelyCause(res.Steps, snap)
	res.Finished = now().UTC()
	return res
}

// diagFileOrder is the order of diag's own files in the archive.
var diagFileOrder = []string{"system.json", "time.json", "network.json", "reachability.verbose.json",
	"service.json", "agent/routes.json", "agent/health-report.json", "agent/live-capture.json"}

// endpointStep turns an endpoint probe into a step. A hop where no address
// accepted is a failure; when some resolved addresses were not tried (more
// than endpointLimits.MaxAddrs, or the run was interrupted) it still fails,
// since the transport's reach is not shown, but the text says how many were
// tried and how many were not, never that every address failed.
func endpointStep(r Reach) doctor.Report {
	name := "reach:" + r.Label
	switch r.Result {
	case "dns_failed":
		return doctor.Report{Name: name, Status: doctor.StatusFail,
			Detail: r.Host + ": DNS " + r.DNS.Error, Summary: "DNS " + r.DNS.Error,
			Hint: "let this host resolve the connector network endpoints (README, Network requirements)"}
	case "tcp_failed":
		why := "not attempted"
		if len(r.TCP) > 0 {
			why = r.TCP[len(r.TCP)-1].Error
		}
		switch {
		case r.Untried > 0 && len(r.TCP) > 0:
			why = fmt.Sprintf("failed on the %d address(es) tried (last: %s); %d address(es) not tried", len(r.TCP), why, r.Untried)
		case r.Untried > 0:
			why = fmt.Sprintf("%d address(es) not tried", r.Untried)
		case len(r.TCP) > 1:
			why = fmt.Sprintf("failed on all %d addresses (last: %s)", len(r.TCP), why)
		}
		return doctor.Report{Name: name, Status: doctor.StatusFail,
			Detail:  fmt.Sprintf("%s: DNS %d ms, TCP %s %s", r.Host, r.DNS.MS, r.Port, why),
			Summary: fmt.Sprintf("DNS %d ms, TCP %s %s", r.DNS.MS, r.Port, why),
			Hint:    "allow outbound TCP and UDP 7844 to the connector network endpoints"}
	}
	ok := r.TCP[len(r.TCP)-1]
	s := fmt.Sprintf("DNS %d ms, TCP %s %d ms", r.DNS.MS, r.Port, ok.MS)
	if n := len(r.TCP) - 1; n > 0 {
		s += fmt.Sprintf(" (after %d unreachable address(es))", n)
	}
	s += ", UDP " + r.UDP
	return doctor.Report{Name: name, Detail: r.Host + ": " + s, Summary: s}
}

func httpsStep(name string, r Reach) doctor.Report {
	var b strings.Builder
	if r.Proxy != "" {
		b.WriteString("via proxy " + r.Proxy + "; ")
	} else if r.DNS != nil {
		fmt.Fprintf(&b, "DNS %d ms; ", r.DNS.MS)
	}
	if len(r.TCP) > 0 {
		c := r.TCP[len(r.TCP)-1]
		if c.Error == "" {
			fmt.Fprintf(&b, "connect %d ms; ", c.MS)
		}
	}
	if r.TLS != nil && r.TLS.Error == "" {
		fmt.Fprintf(&b, "%s %s %d ms; ", r.TLS.Version, r.TLS.CipherSuite, r.TLS.MS)
	}
	if r.HTTP != nil {
		fmt.Fprintf(&b, "HTTP %d, first byte %d ms", r.HTTP.Status, r.HTTP.FirstByteMS)
		if r.HTTP.Keys != nil {
			fmt.Fprintf(&b, ", %d key(s)", *r.HTTP.Keys)
		}
	}
	detail := strings.TrimSuffix(strings.TrimSpace(b.String()), ";")
	rep := doctor.Report{Name: name, Detail: r.Host + ": " + detail}
	switch {
	case r.TLS != nil && r.TLS.Inspection != "" && !r.TLS.Verified:
		rep.Status = doctor.StatusFail
		rep.Detail = r.Host + ": " + r.TLS.Inspection
		rep.Hint = "exempt " + r.Host + " from TLS inspection on the proxy or firewall"
	case r.Result != "ok":
		rep.Status = doctor.StatusFail
		rep.Detail = r.Host + ": " + r.Result
		if detail != "" {
			rep.Detail += " (" + detail + ")"
		}
		rep.Hint = "allow outbound HTTPS 443 to " + r.Host + " (set HTTPS_PROXY if a proxy is required)"
	case r.TLS != nil && r.TLS.NotAfter != nil && time.Until(*r.TLS.NotAfter) < doctor.CertExpiryWarn:
		rep.Status = doctor.StatusWarn
		rep.Hint = "the server certificate of " + r.Host + " expires within 30 days"
	case r.TLS != nil && r.TLS.Inspection != "":
		rep.Status = doctor.StatusWarn
		rep.Detail += "; " + r.TLS.Inspection
		rep.Hint = "exempt " + r.Host + " from TLS inspection; the agent works only while this host trusts the inspecting CA"
	}
	return rep
}

func directoryStep(r Reach) doctor.Report {
	name := "reach:directory"
	switch r.Result {
	case "dns_failed":
		return doctor.Report{Name: name, Status: doctor.StatusFail, Detail: r.Host + ": DNS " + r.DNS.Error,
			Hint: "check the name in ldap.url resolves from this host"}
	case "tcp_failed":
		return doctor.Report{Name: name, Status: doctor.StatusFail,
			Detail: fmt.Sprintf("%s: no address of %d accepted TCP %s", r.Host, len(r.TCP), r.Port),
			Hint:   "allow TCP from this host to the directory (LDAP never uses a proxy)"}
	case "tls_failed":
		return doctor.Report{Name: name, Status: doctor.StatusFail, Detail: r.Host + ": TLS " + r.TLS.Error,
			Hint: "check ldap.ca_file and ldap.server_name match the directory certificate"}
	case "ok":
		ok := 0
		for _, c := range r.TCP {
			if c.Error == "" {
				ok++
			}
		}
		rep := doctor.Report{Name: name, Detail: fmt.Sprintf("%s: %d of %d address(es) accept TCP %s; %s, certificate verified for the configured name, expires %s",
			r.Host, ok, len(r.TCP), r.Port, r.TLS.Version, r.TLS.NotAfter.Format("2006-01-02"))}
		if ok < len(r.TCP) {
			rep.Status, rep.Hint = doctor.StatusWarn, "some addresses of the directory name do not answer; the bridge may pick one of them"
		}
		if r.TLS.NotAfter != nil && time.Until(*r.TLS.NotAfter) < doctor.CertExpiryWarn {
			rep.Status, rep.Hint = doctor.StatusWarn, "renew the directory certificate before it expires"
		}
		return rep
	}
	return doctor.Report{Name: name, Status: doctor.StatusFail, Detail: r.Host + ": " + r.Result}
}

func pathStep(r Reach) doctor.Report {
	p := r.Path
	name := "path:" + r.Label
	rep := doctor.Report{Name: name, Detail: r.Host + ": " + p.String(), Summary: p.String()}
	switch {
	case p.Failures == 0:
	case p.Failures == p.Attempts && r.Proxy == "":
		rep.Status, rep.Hint = doctor.StatusFail, "no direct connection succeeded; see the traceroute hint in summary.txt"
	default:
		rep.Status = doctor.StatusWarn
		rep.Hint = "some connections failed: suspect packet loss or a filtering device; run a traceroute (summary.txt)"
		if r.Proxy != "" {
			rep.Hint = "direct connections fail, which is expected when this host must use the proxy"
		}
	}
	return rep
}

func controlPlaneHost(cp string) string {
	if u, err := url.Parse(cp); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "<control plane host>"
}

// tracerouteHint is the command an operator runs separately when packet
// loss is suspected (diag sends no ICMP and opens no raw socket).
func tracerouteHint(host string) string {
	if runtime.GOOS == "windows" {
		return "tracert -d " + host
	}
	return "traceroute -T -p 443 " + host + "   (as root; or: tracepath " + host + ")"
}

func tracerouteCommands(reach []Reach) map[string]string {
	out := map[string]string{}
	for _, r := range reach {
		if runtime.GOOS == "windows" {
			out[r.Label] = "tracert -d " + r.Host
		} else {
			out[r.Label] = "traceroute -T -p " + r.Port + " " + r.Host
		}
	}
	return out
}

// TimeFacts is time.json.
type TimeFacts struct {
	Local              time.Time `json:"local_time"`
	Zone               string    `json:"time_zone"`
	ControlPlaneSkewS  *int64    `json:"control_plane_skew_seconds"`
	DoctorClock        string    `json:"doctor_clock_skew,omitempty"`
	AgentMeasuredSkewS *int64    `json:"running_agent_skew_seconds"`
	WarnAboveSeconds   int64     `json:"warn_above_seconds"`
	FailAboveSeconds   int64     `json:"fail_above_seconds"`
	Verdict            string    `json:"verdict"`
}

func timeFacts(now time.Time, cp *Reach, reports []doctor.Report, snap *status.Snapshot) TimeFacts {
	zone, _ := now.Zone()
	t := TimeFacts{Local: now, Zone: zone, WarnAboveSeconds: int64(doctor.SkewWarn / time.Second),
		FailAboveSeconds: int64(doctor.SkewFail / time.Second), Verdict: "unknown (the control plane was not reached)"}
	for _, r := range reports {
		if r.Name == "clock_skew" {
			t.DoctorClock = r.Status + ": " + r.Detail
		}
	}
	if snap != nil {
		t.AgentMeasuredSkewS = snap.ControlPlane.ClockSkewSeconds
	}
	if cp != nil && cp.HTTP != nil && cp.HTTP.DateSkewS != nil {
		s := *cp.HTTP.DateSkewS
		t.ControlPlaneSkewS = &s
		abs := max(s, -s)
		switch {
		case abs > t.FailAboveSeconds:
			t.Verdict = "fail: bridge tokens (at most 120 s) will be rejected"
		case abs > t.WarnAboveSeconds:
			t.Verdict = "warn: above 30 s"
		default:
			t.Verdict = "ok"
		}
	}
	return t
}

// hopFor names the hop a check belongs to.
func hopFor(name string) string {
	switch {
	case name == "transport", strings.HasPrefix(name, "tunnel_"), strings.HasPrefix(name, "reach:edge"), strings.HasPrefix(name, "path:edge"):
		return status.HopNetwork
	case name == "clock_skew":
		return status.HopClock
	case strings.Contains(name, "control_plane"), name == "state":
		return status.HopControlPlane
	case name == "bridge_jwks", name == "proxy:jwks", strings.HasSuffix(name, ":issuer"):
		return status.HopSigningKeys
	case name == "ldap_bind":
		return status.HopServiceAccount
	case strings.HasPrefix(name, "ldap_"), strings.HasSuffix(name, ":directory"):
		return status.HopDirectory
	}
	return status.HopUnknown
}

// likelyCause prefers the running agent's own reason (status.ExplainIn),
// then the first failed check, then the first warning.
func likelyCause(steps []doctor.Report, snap *status.Snapshot) Cause {
	if snap != nil && len(snap.Overall.Reasons) > 0 {
		e := status.ExplainIn(snap.Overall.Reasons[0], *snap)
		return Cause{Hop: e.Hop, Summary: e.Summary, Action: e.Action, Source: "running agent (" + snap.Overall.Reasons[0] + ")"}
	}
	for _, want := range []string{doctor.StatusFail, doctor.StatusWarn} {
		for _, s := range steps {
			if s.Status != want {
				continue
			}
			c := Cause{Hop: hopFor(s.Name), Summary: s.Name + ": " + s.Text(false), Action: s.Hint, Source: s.Name}
			if want == doctor.StatusWarn {
				c.Summary = "No check failed. First warning, " + c.Summary
			}
			if c.Action == "" {
				c.Action = "See " + s.Name + " in summary.txt."
			}
			return c
		}
	}
	return Cause{Hop: "", Summary: "No problem found.", Action: "If the problem is intermittent, run diag again while it happens.", Source: "all checks"}
}
