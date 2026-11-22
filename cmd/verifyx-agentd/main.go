// verifyx-agentd is the VerifyX customer-network connector daemon.
// It wraps a pinned cloudflared, enrolls with the control plane, enforces a
// local route allow-list, and heartbeats liveness.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/enroll"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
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
	case "doctor":
		err = cmdDoctor(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("verifyx-agentd", version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatalf("%v", err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `verifyx-agentd — VerifyX customer-network connector

Usage:
  verifyx-agentd enroll --token <tunnel-token> [--control-plane <url>] [--state <path>]
  verifyx-agentd run    [--state <path>] [--cloudflared <path>]
  verifyx-agentd doctor [--cloudflared <path>]
  verifyx-agentd version`)
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	token := fs.String("token", "", "connector tunnel token revealed in the VerifyX console")
	controlPlane := fs.String("control-plane", os.Getenv("VERIFYX_CONTROL_PLANE"), "control plane base URL")
	statePath := fs.String("state", "", "state file path (default ~/.verifyx-agentd/state.json)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return fmt.Errorf("--token is required")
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
	resp, err := enroll.Exchange(ctx, *controlPlane, *token)
	if err != nil {
		return err
	}
	state := &config.State{
		ConnectorID:  resp.ConnectorID,
		TunnelToken:  *token,
		AgentToken:   resp.AgentToken,
		ControlPlane: *controlPlane,
	}
	if err := config.Save(path, state); err != nil {
		return err
	}
	fmt.Printf("enrolled connector %s\n", resp.ConnectorID)
	fmt.Printf("state written to %s (mode 0600)\n", path)
	fmt.Println("credentials are not printed; they are stored only in the state file")
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path")
	cloudflared := fs.String("cloudflared", "", "cloudflared binary path (default: VERIFYX_CLOUDFLARED or PATH)")
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file (JSON); empty leaves the bridge off")
	if err := fs.Parse(args); err != nil {
		return err
	}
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

	// Structured JSON logs from here on; the standard logger routes through it.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	routesPath := filepath.Join(filepath.Dir(path), "routes.json")
	store := allowlist.NewStore(routesPath)
	// Last persisted allow-list; an unreadable file fails closed (empty list).
	if err := store.Load(); err != nil {
		slog.Error("route allow-list load failed; denying all routes until the next sync",
			"event", "agentd_routes_load_failed", "connector_id", state.ConnectorID, "error", err.Error())
	}

	// Initial route sync (best effort — the refresh loop retries).
	syncCtx, syncCancel := context.WithTimeout(ctx, 20*time.Second)
	syncRoutes(syncCtx, store, state)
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
				fetchCtx, cancel := context.WithTimeout(hbCtx, 20*time.Second)
				syncRoutes(fetchCtx, store, state)
				cancel()
			}
		}
	}()

	sender := heartbeat.New(state.ControlPlane, state.ConnectorID, state.AgentToken, version, 30*time.Second)
	go sender.Run(hbCtx, func() heartbeat.Payload {
		routes := store.Count()
		return heartbeat.Payload{Routes: &routes}
	})

	// Directory bridge: off unless a config is given. A config that does not
	// load, or names another connector, stops the run rather than starting
	// without the bridge the operator asked for.
	if *bridgeConfig != "" {
		bcfg, err := bridge.LoadConfig(*bridgeConfig)
		if err != nil {
			return fmt.Errorf("bridge config: %w", err)
		}
		if bcfg.ConnectorID != state.ConnectorID {
			return errors.New("bridge config: connector_id does not match the enrolled connector")
		}
		srv, err := bridge.New(bcfg, bridge.Deps{Logger: slog.Default(), Version: version})
		if err != nil {
			return fmt.Errorf("bridge: %w", err)
		}
		go func() {
			if err := srv.Serve(ctx); err != nil && ctx.Err() == nil {
				slog.Error("directory bridge stopped", "event", "agentd_bridge_serve_failed",
					"connector_id", state.ConnectorID, "error", err.Error())
				stop()
			}
		}()
		slog.Info("directory bridge enabled", "event", "agentd_bridge_enabled", "connector_id", state.ConnectorID)
	}

	log.Printf("agentd: connector %s starting (control plane %s)", state.ConnectorID, state.ControlPlane)
	return supervisor.Run(ctx, *cloudflared, state.TunnelToken)
}

// syncRoutes refreshes the allow-list and logs the outcome. Fetch itself
// decides whether a failure empties the list (fail closed) or keeps it.
func syncRoutes(ctx context.Context, store *allowlist.Store, state *config.State) {
	if err := store.Fetch(ctx, state.ControlPlane, state.ConnectorID, state.AgentToken); err != nil {
		if !errors.Is(ctx.Err(), context.Canceled) {
			slog.Warn("route allow-list sync failed", "event", "agentd_routes_sync_failed",
				"connector_id", state.ConnectorID, "routes", store.Count(), "error", err.Error())
		}
		return
	}
	slog.Info("route allow-list synced", "event", "agentd_routes_synced",
		"connector_id", state.ConnectorID, "routes", store.Count())
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cloudflared := fs.String("cloudflared", "", "cloudflared binary path")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	reports := doctor.Run(*cloudflared)
	failed := false
	for _, r := range reports {
		if !r.OK {
			failed = true
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"checks": reports, "ok": !failed})
	}
	for _, r := range reports {
		status := "ok"
		if !r.OK {
			status = "FAIL"
		}
		fmt.Printf("%-24s %-4s %s\n", r.Name, status, r.Detail)
	}
	if failed {
		return fmt.Errorf("doctor found blocking failures")
	}
	return nil
}

func statePathOrDefault(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	return config.DefaultStatePath()
}
