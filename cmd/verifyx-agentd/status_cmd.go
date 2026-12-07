package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

// Exit codes of the status command.
const (
	statusExitOK          = 0
	statusExitUnhealthy   = 1
	statusExitUnreachable = 2
)

// cmdStatus prints the running agent's snapshot. It exits 0 when overall is
// ok, 1 when degraded or down, and 2 when the agent cannot be reached.
func cmdStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (status.token is read from its directory)")
	asJSON := fs.Bool("json", false, "print the snapshot as JSON")
	live := fs.Bool("live", false, "liveness only: exit 0 when the agent answers and its loops are alive, 1 when a loop is stuck, 2 when it is not running")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: err.Error()}
	}
	if *live {
		return statusLive(filepath.Dir(path), out)
	}
	snap, err := fetchSnapshot(filepath.Dir(path))
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: unreachableMessage(err, filepath.Dir(path))}
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snap); err != nil {
			return err
		}
	} else {
		writeStatusText(out, snap, time.Now())
	}
	if snap.Overall.State != status.OverallOK {
		return &exitError{code: statusExitUnhealthy}
	}
	return nil
}

func fetchSnapshot(stateDir string) (*status.Snapshot, error) {
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return statusapi.NewClient(creds).Snapshot(ctx)
}

func unreachableMessage(err error, stateDir string) string {
	if errors.Is(err, statusapi.ErrNotRunning) {
		return fmt.Sprintf("no running agent found: %v.\n"+
			"Start it with \"verifyx-agentd run\" (the status listener is on by default), "+
			"and run status as an account that can read %s.", err, stateDir)
	}
	return "cannot read the agent's status: " + err.Error()
}

func ago(t *time.Time, now time.Time) string {
	if t == nil {
		return "never"
	}
	d := now.Sub(*t).Truncate(time.Second)
	if d < 0 {
		d = 0
	}
	return d.String() + " ago"
}

// writeStatusText prints one line per dependency (name, state, detail), then
// what each overall reason means and what to do about it.
func writeStatusText(w io.Writer, s *status.Snapshot, now time.Time) {
	writeDependencyLines(w, s, now)
	if len(s.Overall.Reasons) == 0 {
		return
	}
	fmt.Fprintln(w, "\nnext steps:")
	for _, code := range s.Overall.Reasons {
		e := status.ExplainIn(code, *s)
		fmt.Fprintf(w, "  %s: %s\n    failing hop: %s\n    %s\n", code, e.Summary, e.Hop, e.Action)
	}
}

func writeDependencyLines(w io.Writer, s *status.Snapshot, now time.Time) {
	line := func(name, state, detail string) {
		fmt.Fprintf(w, "%-13s %-11s %s\n", name, state, detail)
	}
	reasons := "-"
	if len(s.Overall.Reasons) > 0 {
		reasons = strings.Join(s.Overall.Reasons, ", ")
	}
	line("overall", s.Overall.State, reasons)

	a := s.Agent
	line("agent", "up", fmt.Sprintf("%s %s/%s, pid %d, up %s, connector %s, control plane %s",
		a.Version, a.OS, a.Arch, a.PID, (time.Duration(a.UptimeSeconds)*time.Second).String(), a.ConnectorID, a.ControlPlaneHost))

	t := s.Tunnel
	ready := "readiness unknown"
	if t.Ready != nil {
		ready = "not ready"
		if *t.Ready {
			ready = "ready"
		}
	}
	tunnelDetail := fmt.Sprintf("%s, %s, %d connection(s), %d restart(s)", t.State, ready, t.Connections, t.RestartCount)
	if t.TransportVersion != "" {
		tunnelDetail += ", transport " + t.TransportVersion
	}
	if t.LastExitReason != "" {
		tunnelDetail += ", last exit " + t.LastExitReason
	}
	if t.LastMetricsErrorKind != "" {
		tunnelDetail += ", metrics " + t.LastMetricsErrorKind
	}
	if t.State == status.TunnelBackingOff && t.BackoffSeconds > 0 {
		tunnelDetail += fmt.Sprintf(", next start in %s", (time.Duration(t.BackoffSeconds) * time.Second).String())
	}
	line("tunnel", word(t.State == status.TunnelRunning && t.Ready != nil && *t.Ready), tunnelDetail)

	cp := s.ControlPlane
	var hb string
	switch {
	case cp.LastAttemptAt == nil:
		hb = "no heartbeat sent yet"
	case cp.ConsecutiveFailures == 0:
		hb = fmt.Sprintf("last success %s", ago(cp.LastSuccessAt, now))
	default:
		hb = fmt.Sprintf("%d consecutive failure(s), last error %s", cp.ConsecutiveFailures, cp.LastErrorKind)
		if cp.LastHTTPStatus != 0 {
			hb += fmt.Sprintf(" (HTTP %d)", cp.LastHTTPStatus)
		}
		hb += ", last success " + ago(cp.LastSuccessAt, now)
	}
	hb += ", health report " + cp.HealthReport
	switch cp.AgentVersion.State {
	case status.AgentVersionUnsupported:
		hb += ", agent version unsupported (minimum " + cp.AgentVersion.Minimum + "): upgrade verifyx-agentd"
	case status.AgentVersionUpdateAvailable:
		hb += ", update available (" + cp.AgentVersion.Latest + ")"
	}
	if cp.LastRoundTripMS != nil {
		hb += fmt.Sprintf(", round trip %dms", *cp.LastRoundTripMS)
	}
	if cp.ClockSkewSeconds != nil {
		hb += fmt.Sprintf(", clock skew %ds", *cp.ClockSkewSeconds)
	}
	line("heartbeat", word(cp.LastAttemptAt != nil && cp.ConsecutiveFailures == 0), hb)

	r := s.Routes
	routes := fmt.Sprintf("%d route(s) (agent %d, first_party %d), last sync %s",
		r.Count, r.CountByKind[status.RouteKindAgent], r.CountByKind[status.RouteKindFirstParty], ago(r.LastSyncSuccessAt, now))
	if r.LastSyncErrorKind != "" {
		routes += ", last error " + r.LastSyncErrorKind
	}
	routeState := word(!r.FailClosed && r.LastSyncErrorKind == "" && r.LastSyncSuccessAt != nil)
	if r.FailClosed {
		routeState = "fail-closed"
		routes += ", denying all (" + r.FailClosedReason + ")"
	}
	line("routes", routeState, routes)

	p := s.RouteProxy
	switch {
	case !p.Enabled:
		line("route proxy", "off", "not configured: requests are not checked locally against the allow-list")
	case !p.Enforcing:
		line("route proxy", "not serving", p.Listen)
	default:
		state, detail := "enforcing", fmt.Sprintf("%s, list confirmed %s", p.Listen, ago(p.ListConfirmedAt, now))
		if !p.Allowing {
			state, detail = "refusing", p.Listen+", refusing every request ("+p.RefusingReason+")"
		}
		line("route proxy", state, fmt.Sprintf("%s; %d forwarded, %d refused, %d upstream failure(s)",
			detail, p.Requests.Forwarded, p.Requests.Refused, p.Requests.UpstreamFailed))
	}

	b := s.Bridge
	if !b.Enabled {
		line("bridge", "off", "not configured")
		return
	}
	ldap := "not checked yet"
	if b.LDAPReachable != nil {
		ldap = "unreachable"
		if *b.LDAPReachable {
			ldap = "reachable"
		}
		ldap += " " + ago(b.LDAPCheckedAt, now)
		if b.LDAPErrorKind != "" {
			ldap += " (" + b.LDAPErrorKind + ")"
		}
	}
	jwks := "not fetched yet"
	if b.JWKS.LastFetchOK != nil {
		jwks = fmt.Sprintf("%d key(s), last fetch ok %s", b.JWKS.KeyCount, ago(b.JWKS.LastSuccessAt, now))
		if !*b.JWKS.LastFetchOK {
			jwks = "last fetch failed, last success " + ago(b.JWKS.LastSuccessAt, now)
		}
	}
	bridgeOK := (b.LDAPReachable == nil || *b.LDAPReachable) && (b.JWKS.LastFetchOK == nil || *b.JWKS.LastFetchOK)
	line("bridge", word(bridgeOK), fmt.Sprintf("%s, %s %s, ldap %s; jwks %s; %d authorised, %d denied, %d open cursor(s)",
		b.Listen, b.LDAPTLSMode, b.LDAPServerName, ldap, jwks, b.Requests.Authorized, b.Requests.Denied, b.OpenCursors))
	if b.DirectoryKind != "" {
		line("directory", "ok", fmt.Sprintf("%s, %d naming context(s)", b.DirectoryKind, b.NamingContexts))
	}
	if b.SecretAttributesDropped > 0 {
		line("attributes", "attention", fmt.Sprintf("%d secret-bearing attribute(s) dropped from ldap.allowed_attributes and never returned; see config show or doctor",
			b.SecretAttributesDropped))
	}
	key := "none yet"
	if b.HPKEKey.KID != "" {
		key = "kid " + b.HPKEKey.KID + ", created " + ago(b.HPKEKey.CreatedAt, now)
		if b.HPKEKey.PreviousKID != "" {
			key += "; previous kid " + b.HPKEKey.PreviousKID + " valid until " + b.HPKEKey.PreviousNotAfter.UTC().Format(time.RFC3339)
		}
	}
	line("bridge key", word(b.HPKEKey.KID != ""), key)
	rkey := "none yet"
	if b.ResponseKey.KID != "" {
		rkey = "kid " + b.ResponseKey.KID + ", created " + ago(b.ResponseKey.CreatedAt, now)
		if b.ResponseKey.PreviousKID != "" {
			rkey += "; previous kid " + b.ResponseKey.PreviousKID + " published until " + b.ResponseKey.PreviousNotAfter.UTC().Format(time.RFC3339)
		}
		if s := b.ResponseKey.SigningKID; s != "" && s != b.ResponseKey.KID {
			rkey += "; signing with " + s + " until the control plane confirms the current key"
		}
	}
	line("response key", word(b.ResponseKey.KID != ""), rkey)
	auth := fmt.Sprintf("%d check(s)", b.Authentications.Total)
	if b.Authentications.Total > 0 {
		codes := make([]string, 0, len(b.Authentications.ByResult))
		for c := range b.Authentications.ByResult {
			codes = append(codes, c)
		}
		sort.Strings(codes)
		parts := make([]string, 0, len(codes))
		for _, c := range codes {
			parts = append(parts, fmt.Sprintf("%s %d", c, b.Authentications.ByResult[c]))
		}
		auth += ": " + strings.Join(parts, ", ")
	}
	if l := b.Authentications.Latency; l.Samples > 0 {
		auth += fmt.Sprintf("; last %d: median %dms, p95 %dms, max %dms", l.Samples, l.P50, l.P95, l.Max)
	}
	auth += fmt.Sprintf("; %d in progress, %d user(s) paused, last ok %s", b.Authentications.InFlight, b.Authentications.ThrottledUsers, ago(b.Authentications.LastSuccessAt, now))
	line("sign-ins", "ok", auth)
	line("lockout", lockoutWord(b.Lockout), lockoutDetail(b.Lockout))
}

// lockoutWord is "ok" when the directory's lockout policy was read (or the
// directory has none), "attention" when it could not be read, and
// "unknown" before the first read.
func lockoutWord(l status.Lockout) string {
	switch l.Policy {
	case bridge.PolicyDomain, bridge.PolicyNotAD:
		return "ok"
	case bridge.PolicyUnreadable:
		return "attention"
	default:
		return "unknown"
	}
}

func lockoutDetail(l status.Lockout) string {
	budget := fmt.Sprintf("max_failures %d, cool-down %s", l.EffectiveMaxFailures, time.Duration(l.EffectiveCooldownSeconds)*time.Second)
	switch l.Policy {
	case bridge.PolicyDomain:
		threshold := "no lockout"
		if l.DirectoryThreshold != nil && *l.DirectoryThreshold > 0 {
			threshold = fmt.Sprintf("locks after %d", *l.DirectoryThreshold)
		}
		d := "domain policy " + threshold + "; " + budget
		if l.Reduced {
			d += fmt.Sprintf(" (reduced from the configured %d to stay below the threshold)", l.ConfiguredMaxFailures)
		}
		return d + "; fine-grained policies apply per user"
	case bridge.PolicyNotAD:
		return "not Active Directory: " + budget + " as configured; keep it below the directory's lockout threshold"
	case bridge.PolicyUnreadable:
		return "the domain lockout policy could not be read: " + budget + " as configured; keep it below the lockout threshold"
	default:
		return "not read yet: " + budget
	}
}

func word(ok bool) string {
	if ok {
		return "ok"
	}
	return "attention"
}

// cmdBundle writes the redacted support bundle.
func cmdBundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	output := fs.String("output", "", "zip file to write (default verifyx-agentd-support-<UTC time>.zip)")
	force := fs.Bool("force", false, "overwrite an existing file")
	statePath := fs.String("state", "", "state file path (only its connector id and control plane URL are read)")
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file to include (redacted)")
	resolveTransport := transportFlags(fs, "connector transport binary whose version to record (default: as run finds it)")
	hideFlags(fs, legacyTransportFlag)
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	out := *output
	tb := resolveTransport()
	if out == "" {
		out = "verifyx-agentd-support-" + time.Now().UTC().Format("20060102T150405Z") + ".zip"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := bundle.WriteFile(ctx, out, *force, bundle.Options{
		Version:         version,
		StatePath:       path,
		BridgeConfig:    *bridgeConfig,
		Transport:       tb.Path,
		TransportSource: tb.Source,
		Doctor:          doctor.Options{},
	}); err != nil {
		return err
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		abs = out
	}
	fmt.Printf("support bundle written to %s\n", abs)
	fmt.Println("review its contents before sharing it; it holds no tokens or passwords, but it names hosts and addresses")
	return nil
}

// statusLive is "status --live": liveness for a process supervisor
// (Kubernetes livenessProbe exec, systemd), separate from readiness. It
// exits 0 when the agent answers /healthz with 200 (process up, supervisor,
// heartbeat and route-sync loops ticking), 1 when it answers 503 (a loop is
// stuck: restart it), 2 when no agent answers. A control-plane or directory
// outage does not fail it, because a restart would not fix those.
func statusLive(stateDir string, out io.Writer) error {
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: unreachableMessage(err, stateDir)}
	}
	c := statusapi.NewClient(creds)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := c.Live(ctx)
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: unreachableMessage(err, stateDir)}
	}
	if code == http.StatusOK {
		fmt.Fprintln(out, "alive")
		return nil
	}
	msg := "not alive: a loop is stuck"
	if snap, err := c.Snapshot(ctx); err == nil && len(snap.Agent.StuckLoops) > 0 {
		msg += " (" + strings.Join(snap.Agent.StuckLoops, ", ") + ")"
	}
	fmt.Fprintln(out, msg)
	return &exitError{code: statusExitUnhealthy}
}
