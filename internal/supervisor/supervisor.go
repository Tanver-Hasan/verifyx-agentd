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
	"runtime"
	"strings"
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
	cmd.Env = childEnv(os.Environ(), runtime.GOOS, tunnelToken)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start cloudflared: %w", err)
	}
	return cmd.Wait()
}

// Variables the transport may need, by exact name. Everything else in the
// agent's environment (for example a directory bind password, the agent
// credential, cloud credentials) is withheld from the child.
var (
	childEnvCommon = []string{
		"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TZ", "LANG", "LC_ALL",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
		"NO_AUTOUPDATE",
	}
	childEnvWindows = []string{
		"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP",
		"USERPROFILE", "USERNAME", "USERDOMAIN", "APPDATA", "LOCALAPPDATA", "ProgramData",
		"ProgramFiles", "HOMEDRIVE", "HOMEPATH", "COMPUTERNAME",
	}
)

// childEnvPrefix admits cloudflared's own TUNNEL_* settings (log level,
// protocol, metrics); TUNNEL_TOKEN is always replaced by the agent's token.
const childEnvPrefix = "TUNNEL_"

// childEnv builds the transport's environment from an explicit allow-list of
// the parent's variables plus TUNNEL_TOKEN. Names compare case-insensitively
// on Windows, where the environment is case-insensitive.
func childEnv(parent []string, goos, tunnelToken string) []string {
	windows := goos == "windows"
	allowed := append([]string(nil), childEnvCommon...)
	if windows {
		allowed = append(allowed, childEnvWindows...)
	}
	match := func(a, b string) bool {
		if windows {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	hasPrefix := func(name string) bool {
		if windows {
			return len(name) >= len(childEnvPrefix) && strings.EqualFold(name[:len(childEnvPrefix)], childEnvPrefix)
		}
		return strings.HasPrefix(name, childEnvPrefix)
	}
	out := make([]string, 0, len(allowed)+1)
	for _, kv := range parent {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		if match(name, "TUNNEL_TOKEN") {
			continue
		}
		keep := hasPrefix(name)
		for _, a := range allowed {
			if match(name, a) {
				keep = true
				break
			}
		}
		if keep {
			out = append(out, kv)
		}
	}
	return append(out, "TUNNEL_TOKEN="+tunnelToken)
}
