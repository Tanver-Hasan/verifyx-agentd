// Package supervisor runs cloudflared as a child process, restarting it with
// exponential backoff on exit. The tunnel token is passed via environment, never
// on the command line or in logs.
package supervisor

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"time"
)

// Run supervises the bundled tunnel transport until ctx is cancelled.
// cloudflaredPath may be empty to resolve via PATH (or VERIFYX_CLOUDFLARED
// env override). The tunnel token is passed only via TUNNEL_TOKEN env — never
// on the command line — and argv[0] is masked so the transport's real name
// does not appear in the process list.
func Run(ctx context.Context, cloudflaredPath, tunnelToken string) error {
	if cloudflaredPath == "" {
		cloudflaredPath = os.Getenv("VERIFYX_CLOUDFLARED")
	}
	if cloudflaredPath == "" {
		// Prefer the bundled neutral name; fall back to a system cloudflared
		// for source builds. argv[0] is masked either way.
		if _, err := exec.LookPath("verifyx-transport"); err == nil {
			cloudflaredPath = "verifyx-transport"
		} else {
			cloudflaredPath = "cloudflared"
		}
	}

	backoff := time.Second
	const maxBackoff = 5 * time.Minute
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := runOnce(ctx, cloudflaredPath, tunnelToken)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("agentd: transport exited (%v); restarting in %s", err, backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func runOnce(ctx context.Context, path, tunnelToken string) error {
	cmd := exec.CommandContext(ctx, path)
	// argv[0] is masked: ps shows "verifyx-transport", not the real binary name.
	cmd.Args = []string{"verifyx-transport", "tunnel", "run"}
	cmd.Env = append(os.Environ(), "TUNNEL_TOKEN="+tunnelToken)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start cloudflared: %w", err)
	}
	return cmd.Wait()
}
