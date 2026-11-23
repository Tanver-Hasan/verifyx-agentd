package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

// hideFlags makes fs's -help list every flag except the named ones: the
// deprecated aliases keep working but are not documented.
func hideFlags(fs *flag.FlagSet, hidden ...string) {
	skip := map[string]bool{}
	for _, h := range hidden {
		skip[h] = true
	}
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "Usage of %s:\n", fs.Name())
		shown := flag.NewFlagSet(fs.Name(), flag.ContinueOnError)
		shown.SetOutput(out)
		fs.VisitAll(func(f *flag.Flag) {
			if !skip[f.Name] {
				shown.Var(f.Value, f.Name, f.Usage)
			}
		})
		shown.PrintDefaults()
	}
}

// deprecationOut is where deprecation notes go (tests replace it).
var deprecationOut io.Writer = os.Stderr

var deprecationNotes sync.Map

// deprecated prints msg on standard error once per process.
func deprecated(msg string) {
	if _, seen := deprecationNotes.LoadOrStore(msg, true); !seen {
		fmt.Fprintln(deprecationOut, "verifyx-agentd: "+msg)
	}
}

// legacyTransportFlag is the deprecated, hidden alias of --transport.
const legacyTransportFlag = "cloudflared"

// transportFlags registers --transport and its hidden deprecated alias on
// fs. Call the returned function after Parse: it prints the deprecation
// notes and resolves the binary (supervisor.Resolve).
func transportFlags(fs *flag.FlagSet, usage string) func() supervisor.Binary {
	transport := fs.String("transport", "", usage)
	legacy := fs.String(legacyTransportFlag, "", "deprecated alias of --transport")
	return func() supervisor.Binary {
		if *legacy != "" {
			deprecated("this flag is deprecated; use --transport")
		}
		if supervisor.LegacySettingInUse() {
			deprecated("a deprecated environment variable names the transport; use " + supervisor.EnvTransport)
		}
		return supervisor.Resolve(*transport, *legacy)
	}
}

// envOr is the value of the environment variable name, or def when unset.
func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// parseLogLevel reads --log-level.
func parseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("--log-level must be debug, info, warn or error")
}
