// verifyx-agentd is the VerifyX customer-network connector daemon.
// It supervises the pinned connector transport, enrolls with the control
// plane, enforces a
// local route allow-list, and heartbeats liveness.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/accountref"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/console"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/enroll"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/healthreport"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/routeproxy"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/tunnelhealth"
)

// version is overridden at release build time with -ldflags "-X main.version=<semver>".
var version = "0.1.0"

func main() {
	log.SetPrefix("verifyx-agentd: ")
	log.SetFlags(log.LstdFlags | log.LUTC)

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:], os.Stdout)
	case "doctor":
		err = cmdDoctor(os.Args[2:])
	case "bundle":
		err = cmdBundle(os.Args[2:])
	case "diag":
		err = cmdDiag(os.Args[2:], os.Stdout)
	case "console":
		err = cmdConsole(os.Args[2:], os.Stdout)
	case "routes":
		err = cmdRoutes(os.Args[2:], os.Stdout)
	case "events":
		err = cmdEvents(os.Args[2:], os.Stdout)
	case "directory":
		err = cmdDirectory(os.Args[2:], os.Stdout)
	case "bridge":
		err = cmdBridge(os.Args[2:], os.Stdout)
	case "config":
		err = cmdConfig(os.Args[2:], os.Stdout)
	case "version", "--version", "-v":
		fmt.Println("verifyx-agentd", version)
	default:
		usage()
		os.Exit(2)
	}
	var exit *exitError
	if errors.As(err, &exit) {
		if exit.msg != "" {
			fmt.Fprintln(os.Stderr, "verifyx-agentd:", exit.msg)
		}
		os.Exit(exit.code)
	}
	if err != nil {
		log.Fatalf("%v", err)
	}
}

// exitError ends the process with a specific exit code and an optional
// message on standard error.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return fmt.Sprintf("exit %d: %s", e.code, e.msg) }

func usage() {
	fmt.Fprintln(os.Stderr, usageText)
}

// usageText is the top-level help. The deprecated aliases (--token,
// --token-file, the old transport flag and variable) still work but are not
// listed here or in any command's -help.
const usageText = `verifyx-agentd — VerifyX customer-network connector

Usage:
  verifyx-agentd enroll --code-file <path|-> [--control-plane <url>] [--state <path>]
  verifyx-agentd enroll --code <enrollment-code> [--control-plane <url>] [--state <path>]
  verifyx-agentd run    [--state <path>] [--transport <path>] [--bridge-config <path>]
                        [--route-proxy-listen <addr>] [--route-proxy-max-age <duration>]
                        [--status-listen <addr>] [--tunnel-metrics <addr|auto>] [--console-listen <addr>]
                        [--log-level debug|info|warn|error]
  verifyx-agentd status [--state <path>] [--json] [--live]
  verifyx-agentd doctor [--transport <path>] [--state <path>] [--control-plane <url>]
                        [--bridge-config <path>] [--json] [--verbose]
  verifyx-agentd bundle [--output <file.zip>] [--force] [--state <path>] [--bridge-config <path>] [--transport <path>]
  verifyx-agentd diag   [--output <file.zip>] [--force] [--state <path>] [--bridge-config <path>] [--transport <path>]
                        [--json] [--quick] [--no-directory] [--duration <15s..60s>]
  verifyx-agentd console url [--state <path>]
  verifyx-agentd routes [--state <path>] [--json]
  verifyx-agentd events [--state <path>] [--level <level>] [--event <text>] [--json]
  verifyx-agentd directory test   --bridge-config <path> [--filter <ldap filter>] [--scope base|one|sub]
  verifyx-agentd directory lookup --bridge-config <path> --attribute <name> --value <login>
  verifyx-agentd directory verify --bridge-config <path> --login <value> [--password-file <path|->]
                        [--groups none|direct|nested] [--attributes a,b] [--json]
  verifyx-agentd bridge key show|rotate [--state <path>] [--bridge-config <path>] [--json]
  verifyx-agentd config show [--bridge-config <path>] [--state <path>]
  verifyx-agentd version

The connector transport (verifyx-transport) ships beside verifyx-agentd in
every release archive and in the container image; nothing else needs to be
installed.`

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	codeFlag := fs.String("code", "", "enrollment code shown in the VerifyX console (prefer --code-file: a flag value is visible in the process list)")
	codeFile := fs.String("code-file", "", "read the enrollment code from this file; - reads standard input")
	legacyFlag := fs.String("token", "", "deprecated alias of --code")
	legacyFile := fs.String("token-file", "", "deprecated alias of --code-file")
	controlPlane := fs.String("control-plane", os.Getenv("VERIFYX_CONTROL_PLANE"), "control plane base URL")
	statePath := fs.String("state", "", "state file path (default ~/.verifyx-agentd/state.json)")
	hideFlags(fs, "token", "token-file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	value, file := *codeFlag, *codeFile
	if *legacyFlag != "" {
		deprecated("--token is deprecated; use --code-file (or --code)")
		if value == "" {
			value = *legacyFlag
		} else {
			return errors.New("use either --code or --token, not both")
		}
	}
	if *legacyFile != "" {
		deprecated("--token-file is deprecated; use --code-file")
		if file == "" {
			file = *legacyFile
		} else {
			return errors.New("use either --code-file or --token-file, not both")
		}
	}
	code, err := resolveToken(value, file, os.Stdin)
	if err != nil {
		return err
	}
	if *controlPlane == "" {
		return fmt.Errorf("--control-plane is required (or set VERIFYX_CONTROL_PLANE)")
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return enrollAndSave(ctx, *controlPlane, code, path, os.Stdout)
}

// enrollAndSave exchanges the enrollment code and writes the state file. The
// transport credential stored is the control plane's transport_token when
// it sent one, else the entered value (enroll.Response.TransportCredential).
// Nothing secret is written to out or to any log.
func enrollAndSave(ctx context.Context, controlPlane, code, path string, out io.Writer) error {
	resp, err := enroll.Exchange(ctx, controlPlane, code)
	if err != nil {
		return err
	}
	state := &config.State{
		ConnectorID:  resp.ConnectorID,
		TunnelToken:  resp.TransportCredential(code),
		AgentToken:   resp.AgentToken,
		ControlPlane: controlPlane,
	}
	if err := config.Save(path, state); err != nil {
		return err
	}
	fmt.Fprintf(out, "enrolled connector %s\n", resp.ConnectorID)
	fmt.Fprintf(out, "state written to %s (owner-only)\n", path)
	fmt.Fprintln(out, "credentials are not printed; they are stored only in the state file")
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path")
	resolveTransport := transportFlags(fs, "connector transport binary (default: "+supervisor.EnvTransport+", else verifyx-transport beside verifyx-agentd, else on PATH)")
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file (JSON); empty leaves the bridge off")
	statusListen := fs.String("status-listen", statusapi.DefaultListen, "loopback address of the local status listener; empty disables it")
	tunnelMetrics := fs.String("tunnel-metrics", supervisor.MetricsAuto, "loopback address for the connector transport's metrics listener, or auto for a free port")
	consoleListen := fs.String("console-listen", os.Getenv("VERIFYX_CONSOLE_LISTEN"), "loopback address of the local admin console (for example 127.0.0.1:7394); empty leaves it off")
	routeProxyListen := fs.String("route-proxy-listen", os.Getenv("VERIFYX_ROUTE_PROXY_LISTEN"), "loopback address of the local route proxy that checks every forwarded request against the route allow-list (for example 127.0.0.1:7395); empty leaves it off")
	routeProxyMaxAgeText := fs.String("route-proxy-max-age", envOr("VERIFYX_ROUTE_PROXY_MAX_AGE", routeproxy.DefaultMaxAge.String()), "how long the route proxy keeps forwarding on a route list VerifyX has not confirmed (1m to 24h)")
	logLevel := fs.String("log-level", envOr("VERIFYX_LOG_LEVEL", "info"), "log level: debug, info, warn or error (debug also keeps the connector transport's raw output for the support bundle)")
	hideFlags(fs, legacyTransportFlag)
	if err := fs.Parse(args); err != nil {
		return err
	}
	routeProxyMaxAge, err := time.ParseDuration(*routeProxyMaxAgeText)
	if err == nil {
		err = routeproxy.ValidateMaxAge(routeProxyMaxAge)
	}
	if err != nil {
		return fmt.Errorf("--route-proxy-max-age: %w", err)
	}
	level, err := parseLogLevel(*logLevel)
	if err != nil {
		return err
	}
	transport := resolveTransport()
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	state, err := config.Load(path)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The status registry is the single source of truth for status, the
	// status listener and the support bundle.
	reg := status.New(status.Config{
		Version:      version,
		ConnectorID:  state.ConnectorID,
		ControlPlane: state.ControlPlane,
		StatePath:    path,
	})

	// Structured JSON logs from here on; the standard logger routes through
	// it, and every event also lands (allow-listed) in the event ring.
	slog.SetDefault(slog.New(reg.LogHandler(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))))

	// Liveness: each long-running loop ticks the registry; /healthz and
	// "status --live" fail when one stops (status.LivenessFactor intervals).
	reg.ExpectLoop(status.LoopSupervisor, supervisor.TickInterval)
	reg.ExpectLoop(status.LoopHeartbeat, 30*time.Second)
	reg.ExpectLoop(status.LoopRouteSync, 30*time.Second)

	supCfg := supervisor.Config{
		Transport:   transport.Path,
		TunnelToken: state.TunnelToken,
		MetricsAddr: *tunnelMetrics,
		Reporter:    reg,
		OnTick:      func() { reg.LoopTick(status.LoopSupervisor) },
	}
	if level <= slog.LevelDebug {
		// Raw transport output is kept only at debug (see status.debuglines.go).
		supCfg.RawOutput = reg.AddTransportDebugLine
	}
	sup, err := supervisor.New(supCfg)
	if err != nil {
		return err
	}
	slog.Info("connector transport selected", "event", "agentd_transport_selected", "mode", transport.Source)

	// Status listener: loopback only, started before anything else so that
	// a port conflict stops the run instead of leaving it unobservable.
	stopStatus := func() {}
	if *statusListen != "" {
		reportPreviousAgent(ctx, filepath.Dir(path))
		stopStatus, err = startStatusListener(ctx, *statusListen, filepath.Dir(path), reg)
		if err != nil {
			return fmt.Errorf("%w (pass --status-listen \"\" to disable it)", err)
		}
	}
	defer stopStatus()

	routesPath := filepath.Join(filepath.Dir(path), "routes.json")
	store := allowlist.NewStore(routesPath)
	// Last persisted allow-list; an unreadable file fails closed (empty list).
	if err := store.Load(); err != nil {
		slog.Error("route allow-list load failed; denying all routes until the next sync",
			"event", "agentd_routes_load_failed", "connector_id", state.ConnectorID, "error", err.Error())
	}
	reportRouteState(reg, store)

	// Initial route sync (best effort — the refresh loop retries).
	syncCtx, syncCancel := context.WithTimeout(ctx, 20*time.Second)
	_ = syncRoutes(syncCtx, store, state, reg)
	syncCancel()

	// Heartbeat + route refresh loop.
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				reg.LoopTick(status.LoopRouteSync)
				fetchCtx, cancel := context.WithTimeout(hbCtx, 20*time.Second)
				_ = syncRoutes(fetchCtx, store, state, reg)
				cancel()
			}
		}
	}()

	// Route proxy: off unless --route-proxy-listen is set. Started after the
	// first sync (so it does not refuse a list about to arrive) and before
	// the heartbeat (so the first report describes it). A listen failure
	// stops the run rather than leaving the operator's enforcement off.
	if *routeProxyListen != "" {
		stopProxy, err := startRouteProxy(ctx, *routeProxyListen, routeProxyMaxAge, store, reg)
		if err != nil {
			return fmt.Errorf("%w (unset --route-proxy-listen / VERIFYX_ROUTE_PROXY_LISTEN to disable it)", err)
		}
		defer stopProxy()
	}

	// Directory bridge: off unless a config is given. A config that does not
	// load, or names another connector, stops the run rather than starting
	// without the bridge the operator asked for.
	var serveBridge func(context.Context) error
	var bcfg *bridge.Config
	var bridgeSrv *bridge.Server
	var bridgeKeys *credkey.Ring
	var responseKeys *respkey.Ring
	if *bridgeConfig != "" {
		bcfg, err = bridge.LoadConfig(*bridgeConfig)
		if err != nil {
			return fmt.Errorf("bridge config: %w", err)
		}
		if bcfg.ConnectorID != state.ConnectorID {
			return errors.New("bridge config: connector_id does not match the enrolled connector")
		}
		// The password-encryption key lives beside the state file, never in
		// the bridge config; it is created on first use.
		ring, err := credkey.LoadOrCreate(filepath.Join(filepath.Dir(path), credkey.FileName),
			credkey.Options{Grace: time.Duration(bcfg.HPKE.PreviousKeyGrace)})
		if err != nil {
			return fmt.Errorf("bridge key: %w", err)
		}
		bridgeKeys = ring
		reportBridgeKeys(reg, ring)
		// The response-signing key (VerifyX-Bridge-Signature) lives beside
		// the state file too; created on first use, refused (never repaired)
		// when not owner-only, rotated together with the HPKE key.
		resp, err := respkey.LoadOrCreate(filepath.Join(filepath.Dir(path), respkey.FileName),
			respkey.Options{Grace: time.Duration(bcfg.HPKE.PreviousKeyGrace)})
		if err != nil {
			return fmt.Errorf("bridge response-signing key: %w", err)
		}
		responseKeys = resp
		reportResponseKeys(reg, resp)
		// The account reference key (account_ref in verify-credentials
		// replies) lives beside the state file too; created on first use,
		// refused (never repaired) when not owner-only.
		refs, err := accountref.LoadOrCreate(filepath.Join(filepath.Dir(path), accountref.FileName))
		if err != nil {
			return fmt.Errorf("bridge account reference key: %w", err)
		}
		srv, err := bridge.New(bcfg, bridge.Deps{Logger: slog.Default(), Version: version, Reporter: reg, Keys: ring, AccountRefs: refs, ResponseKeys: resp})
		if err != nil {
			return fmt.Errorf("bridge: %w", err)
		}
		bridgeSrv = srv
		reg.EnableBridge(status.BridgeInfo{
			Listen:         bcfg.Listen,
			LDAPTLSMode:    bcfg.LDAP.TLSMode(),
			LDAPServerName: bcfg.LDAP.EffectiveServerName(),

			SecretAttributesDropped: len(bcfg.DroppedSecretAttributes()),
		}, srv.OpenCursors)
		reg.SetBridgeGauges(srv.InFlightChecks, srv.PausedUsers)
		// Serve closes open paged searches and their LDAP connections when
		// it shuts down.
		serveBridge = srv.Serve
		// Read the directory's lockout policy once at start, so status shows
		// the failure budget before the first sign-in (it is re-read every 5 minutes
		// on the sign-in path). One shot, not a loop.
		go srv.Prime(ctx)
		slog.Info("directory bridge enabled", "event", "agentd_bridge_enabled", "connector_id", state.ConnectorID)
	}

	// Heartbeat with the health report. Started after the bridge is set up,
	// so the first report already describes it.
	// lastReport keeps the health report last built for a heartbeat, for the
	// console's "Reported to VerifyX" card.
	var lastReport atomic.Pointer[console.SentReport]
	sender := heartbeat.New(state.ControlPlane, state.ConnectorID, state.AgentToken, version, 30*time.Second)
	sender.SetReporter(reg)
	sender.SetTick(func() { reg.LoopTick(status.LoopHeartbeat) })
	if responseKeys != nil {
		sender.SetResponseKeysHook(responseKeysHook(reg, responseKeys))
	}
	go sender.Run(hbCtx, func() heartbeat.Payload {
		// The full health report, clamped to the control plane's contract,
		// and the bridge's HPKE public keys (re-read first, so a rotation by
		// "bridge key rotate" is published within one interval).
		p := heartbeat.Payload{Health: healthreport.Build(reg.Snapshot())}
		lastReport.Store(&console.SentReport{At: time.Now().UTC(), Health: *p.Health})
		if bridgeKeys != nil {
			if err := bridgeKeys.Refresh(); err != nil {
				slog.Error("bridge key refresh failed", "event", "agentd_bridge_key_refresh_failed", "error_kind", "key_file")
			}
			reportBridgeKeys(reg, bridgeKeys)
			p.BridgeKeys = heartbeatKeys(bridgeKeys.Keys())
		}
		if responseKeys != nil {
			// Re-read first, so a rotation is signed with and published
			// within one interval.
			if err := responseKeys.Refresh(); err != nil {
				slog.Error("bridge response key refresh failed", "event", "agentd_bridge_response_key_refresh_failed", "error_kind", "key_file")
			}
			reportResponseKeys(reg, responseKeys)
			p.BridgeResponseKeys = heartbeatResponseKeys(responseKeys.Keys())
		}
		return p
	})

	// The transport's version (for status) and readiness (every 15 s).
	go func() {
		if v, err := supervisor.Version(hbCtx, sup.Binary()); err == nil {
			reg.SetTransportVersion(v)
		}
	}()
	go tunnelhealth.Poll(hbCtx, sup.MetricsAddr, tunnelhealth.DefaultInitialDelay, tunnelhealth.DefaultInterval,
		func(r tunnelhealth.Result) { reg.TunnelReadiness(r.Ready, r.Connections, r.ErrorKind) })

	// Local admin console: off unless --console-listen is set.
	if *consoleListen != "" {
		deps := console.Deps{
			Status:     reg,
			Routes:     store.Snapshot,
			SyncRoutes: func(ctx context.Context) error { return syncRoutes(ctx, store, state, reg) },
			RunChecks: func(ctx context.Context) []doctor.Report {
				return doctor.Run(ctx, doctor.Options{
					Transport: sup.Binary(), TransportSource: transport.Source, ControlPlane: state.ControlPlane, ConnectorID: state.ConnectorID,
					StateDir: filepath.Dir(path), StatePath: path,
					Bridge: bcfg, WithSecrets: bcfg != nil,
				})
			},
			WriteBundle: func(ctx context.Context, w io.Writer) error {
				return bundle.Write(ctx, w, bundle.Options{
					Version: version, StatePath: path, BridgeConfig: *bridgeConfig, Transport: sup.Binary(), TransportSource: transport.Source, Source: reg,
				})
			},
			Settings: console.Settings{
				Version: version, StatePath: path, BridgeConfigPath: *bridgeConfig, Transport: sup.Binary(),
				StatusListen: *statusListen, TunnelMetrics: *tunnelMetrics, RouteProxyListen: *routeProxyListen, ControlPlaneURL: state.ControlPlane,
			},
			LastReport: lastReport.Load,
			Logger:     slog.Default(),
		}
		if bridgeSrv != nil { // never a typed nil in the interface
			deps.Directory = bridgeSrv
		}
		stopConsole, err := startConsole(ctx, *consoleListen, filepath.Dir(path), deps)
		if err != nil {
			return fmt.Errorf("%w (unset --console-listen / VERIFYX_CONSOLE_LISTEN to disable it)", err)
		}
		defer stopConsole()
	}

	slog.Info("agent starting", "event", "agentd_starting", "connector_id", state.ConnectorID, "version", version)
	return runServices(ctx, sup.Run, serveBridge, bridgeShutdownWait)
}

// startStatusListener listens on addr (loopback only), writes status.token
// into stateDir and serves reg until ctx is cancelled. The returned stop
// function shuts the listener down, removes the token file and waits.
func startStatusListener(ctx context.Context, addr, stateDir string, reg *status.Registry) (func(), error) {
	ln, err := statusapi.Listen(ctx, addr)
	if err != nil {
		return nil, err
	}
	srv, err := statusapi.NewServer(ln, stateDir, reg, slog.Default())
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(sctx); err != nil {
			slog.Error("status listener stopped", "event", "agentd_status_listener_failed", "error", err.Error())
		}
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

// startConsole listens on addr (loopback only), writes console.token into
// stateDir and serves the console until ctx is cancelled. The returned stop
// function shuts it down, removes the token file and waits.
func startConsole(ctx context.Context, addr, stateDir string, deps console.Deps) (func(), error) {
	ln, err := console.Listen(ctx, addr)
	if err != nil {
		return nil, err
	}
	srv, err := console.New(ln, stateDir, deps)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(cctx); err != nil {
			slog.Error("console stopped", "event", "agentd_console_listener_failed", "error", err.Error())
		}
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

// startRouteProxy listens on addr (loopback only) and serves the route proxy
// over store until ctx is cancelled. The returned stop function shuts it
// down and waits.
func startRouteProxy(ctx context.Context, addr string, maxAge time.Duration, store *allowlist.Store, reg *status.Registry) (func(), error) {
	ln, err := routeproxy.Listen(ctx, addr)
	if err != nil {
		return nil, err
	}
	srv, err := routeproxy.New(ln, routeproxy.Config{Routes: store, MaxAge: maxAge, Logger: slog.Default(), Reporter: reg})
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	reg.EnableRouteProxy(status.RouteProxyInfo{Listen: ln.Addr().String(), MaxAge: maxAge}, func() status.RouteProxyList {
		return routeProxyList(srv.ListState())
	})
	pctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(pctx); err != nil {
			slog.Error("route proxy stopped", "event", "agentd_route_proxy_failed", "error_kind", "serve")
		}
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

// routeProxyList adapts routeproxy.Server.ListState to the status registry.
func routeProxyList(allowing bool, reason string, syncedAt time.Time) status.RouteProxyList {
	l := status.RouteProxyList{Allowing: allowing, RefusingReason: reason}
	if !syncedAt.IsZero() {
		t := syncedAt.UTC()
		l.ConfirmedAt = &t
	}
	return l
}

func reportRouteState(reg *status.Registry, store *allowlist.Store) {
	st := store.State()
	reg.RouteStateChanged(status.RouteState{
		Count:            st.Count,
		CountByKind:      st.CountByKind,
		FailClosed:       st.FailClosed,
		FailClosedReason: st.FailClosedReason,
	})
}

// bridgeShutdownWait bounds how long run waits for the bridge to drain on
// exit. The bridge's own shutdown timeout is shorter.
const bridgeShutdownWait = 15 * time.Second

// runServices runs the tunnel supervisor and, when serveBridge is not nil,
// the directory bridge, until ctx is cancelled (a stop the operator asked
// for) or one of them fails. Either way it stops the other and waits, at
// most shutdownWait, for the bridge to finish its graceful shutdown.
//
// It returns nil for a requested stop, so SIGINT/SIGTERM exit 0, and an
// error for a real failure: the bridge failing, the supervisor failing, or
// the bridge not stopping in time.
func runServices(ctx context.Context, supervise, serveBridge func(context.Context) error, shutdownWait time.Duration) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var bridgeDone chan error
	if serveBridge != nil {
		bridgeDone = make(chan error, 1)
		go func() {
			err := serveBridge(runCtx)
			if err != nil && runCtx.Err() == nil {
				slog.Error("directory bridge stopped", "event", "agentd_bridge_serve_failed", "error", err.Error())
				cancel() // stop the supervisor too: the operator asked for the bridge
			}
			bridgeDone <- err
		}()
	}

	supErr := supervise(runCtx)
	requested := ctx.Err() != nil
	cancel()

	var bridgeErr error
	if bridgeDone != nil {
		select {
		case bridgeErr = <-bridgeDone:
		case <-time.After(shutdownWait):
			slog.Error("directory bridge did not stop in time", "event", "agentd_bridge_shutdown_timeout")
			return errors.New("directory bridge did not stop within the shutdown timeout")
		}
	}

	// A bridge that failed on its own is a failure even though its failure
	// is what stopped the supervisor.
	if bridgeErr != nil && !requested {
		return fmt.Errorf("directory bridge: %w", bridgeErr)
	}
	if supErr != nil && !errors.Is(supErr, context.Canceled) {
		return supErr
	}
	if requested {
		slog.Info("agent stopped", "event", "agentd_stopped")
		return nil
	}
	if supErr != nil {
		return supErr
	}
	return errors.New("tunnel supervisor stopped unexpectedly")
}

// syncRoutes refreshes the allow-list and logs the outcome. Fetch itself
// decides whether a failure empties the list (fail closed) or keeps it.
// routeSyncMu serialises route syncs: the refresh loop and the console's
// "Sync now" use the same path.
var routeSyncMu sync.Mutex

func syncRoutes(ctx context.Context, store *allowlist.Store, state *config.State, reg *status.Registry) error {
	routeSyncMu.Lock()
	defer routeSyncMu.Unlock()
	err := store.Fetch(ctx, state.ControlPlane, state.ConnectorID, state.AgentToken)
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return err // stopping: not a sync result
	}
	reg.RouteSync(allowlist.ErrorKind(err))
	reportRouteState(reg, store)
	logRoutePersistFailures(state.ConnectorID, err)
	if err != nil {
		slog.Warn("route allow-list sync failed", "event", "agentd_routes_sync_failed",
			"connector_id", state.ConnectorID, "routes", store.Count(),
			"error_kind", allowlist.ErrorKind(err), "error", err.Error())
		return err
	}
	slog.Info("route allow-list synced", "event", "agentd_routes_synced",
		"connector_id", state.ConnectorID, "routes", store.Count())
	return nil
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	resolveTransport := transportFlags(fs, "connector transport binary to check (default: as run finds it)")
	asJSON := fs.Bool("json", false, "emit JSON report (details include endpoint host names and paths)")
	verbose := fs.Bool("verbose", false, "show endpoint host names and paths in the details")
	statePath := fs.String("state", "", "state file path (its control plane URL and connector id are used; no secret is read)")
	controlPlane := fs.String("control-plane", "", "control plane base URL (default: the enrolled one from the state file, else VERIFYX_CONTROL_PLANE)")
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file to check")
	hideFlags(fs, legacyTransportFlag)
	if err := fs.Parse(args); err != nil {
		return err
	}
	tb := resolveTransport()
	opts := doctor.Options{Transport: tb.Path, TransportSource: tb.Source, BridgeConfig: *bridgeConfig, WithSecrets: true}
	if path, err := statePathOrDefault(*statePath); err == nil {
		opts.StateDir, opts.StatePath = filepath.Dir(path), path
		if pub, err := config.LoadPublic(path); err == nil {
			opts.ControlPlane = pub.ControlPlane
			opts.ConnectorID = pub.ConnectorID
		}
	}
	// An explicit flag wins over the state file; the environment variable
	// is the last resort.
	if *controlPlane != "" {
		opts.ControlPlane = *controlPlane
	} else if opts.ControlPlane == "" {
		opts.ControlPlane = os.Getenv("VERIFYX_CONTROL_PLANE")
	}
	reports := doctor.Run(context.Background(), opts)
	return writeDoctorReport(os.Stdout, reports, *asJSON, *verbose)
}

var errDoctorFailed = errors.New("doctor found blocking failures")

// doctorOutcome is the command's result for a set of checks: an error (a
// non-zero exit) when any check failed, in text and JSON mode alike.
// Warnings and skipped checks do not fail the command.
func doctorOutcome(reports []doctor.Report) error {
	for _, r := range reports {
		if r.Failed() {
			return errDoctorFailed
		}
	}
	return nil
}

// writeDoctorReport prints the checks. Text output shows each check's
// neutral summary (no endpoint host names or paths) unless verbose; JSON
// always carries the full detail.
func writeDoctorReport(w io.Writer, reports []doctor.Report, asJSON, verbose bool) error {
	outcome := doctorOutcome(reports)
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"checks": reports, "ok": outcome == nil}); err != nil {
			return err
		}
		return outcome
	}
	for _, r := range reports {
		label := "ok"
		switch {
		case r.Failed():
			label = "FAIL"
		case r.Status == doctor.StatusWarn:
			label = "WARN"
		case r.Status == doctor.StatusSkipped:
			label = "SKIP"
		}
		fmt.Fprintf(w, "%-24s %-4s %s\n", r.Name, label, r.Text(verbose))
		if r.Hint != "" && label != "ok" {
			fmt.Fprintf(w, "%-24s %-4s hint: %s\n", "", "", r.Hint)
		}
	}
	return outcome
}

// maxTokenFileBytes caps what --token-file reads.
const maxTokenFileBytes = 64 << 10

// resolveToken returns the enrollment code from --code or --code-file
// (exactly one). A token file of "-" reads stdin. Trailing whitespace and
// newlines are trimmed; an empty token is an error. Errors never contain
// the token.
func resolveToken(flagValue, file string, stdin io.Reader) (string, error) {
	switch {
	case flagValue != "" && file != "":
		return "", errors.New("use either --code or --code-file, not both")
	case file == "":
		if flagValue == "" {
			return "", errors.New("--code-file (or --code) is required: enter the enrollment code from the VerifyX console")
		}
		return flagValue, nil
	}
	var r io.Reader
	if file == "-" {
		r = stdin
	} else {
		f, err := os.Open(file)
		if err != nil {
			return "", fmt.Errorf("--code-file: %w", err)
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxTokenFileBytes+1))
	if err != nil {
		return "", errors.New("--code-file: read failed")
	}
	if len(raw) > maxTokenFileBytes {
		return "", errors.New("--code-file: file is too large to be an enrollment code")
	}
	token := strings.TrimRight(string(raw), " \t\r\n")
	if token == "" {
		return "", errors.New("--code-file: the enrollment code is empty")
	}
	return token, nil
}

func statePathOrDefault(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	return config.DefaultStatePath()
}

// reportPreviousAgent logs what a status.token left by an earlier agent on
// this state directory says (see statusapi.PreviousAgent). It only reports:
// it never stops another process.
func reportPreviousAgent(ctx context.Context, stateDir string) {
	switch statusapi.PreviousAgent(ctx, stateDir) {
	case statusapi.PreviousRunning:
		slog.Warn("another agent answers on this state directory's status listener",
			"event", "agentd_previous_agent_running", "state", statusapi.PreviousRunning)
	case statusapi.PreviousUnclean:
		slog.Warn("the previous agent was stopped without a clean shutdown; its connector transport is stopped by the OS on Linux and Windows, but may still be running elsewhere",
			"event", "agentd_previous_agent_unclean", "state", statusapi.PreviousUnclean)
	}
}

// logRoutePersistFailures logs each write that failed while the route list
// was emptied to fail closed (the step only; the running agent already
// denies every route).
func logRoutePersistFailures(connectorID string, err error) {
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		return
	}
	for _, e := range joined.Unwrap() {
		var pe *allowlist.PersistError
		if errors.As(e, &pe) {
			slog.Error("route allow-list fail-closed state could not be fully persisted",
				"event", "agentd_routes_persist_failed", "connector_id", connectorID, "step", pe.Step)
		}
	}
}
