package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/diag"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
)

// diagSeams lets tests point diag at fake endpoints; nil in production.
var diagSeams func(*diag.Options)

// cmdDiag runs every diagnostic on this host, prints a checklist as each
// step finishes, and writes one archive for support. Exit 0: no check
// failed; 1: a check failed; 2: usage or file error. The output never
// uses colour or carriage returns, so it reads the same in a terminal, a
// log file or a pipe.
func cmdDiag(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("diag", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (only its connector id and control plane URL are read)")
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file (tests the directory and includes the config, redacted)")
	resolveTransport := transportFlags(fs, "connector transport binary to check (default: as run finds it)")
	output := fs.String("output", "", "zip file to write (default verifyx-agentd-diag-<UTC time>.zip in the current directory)")
	force := fs.Bool("force", false, "overwrite an existing output file")
	asJSON := fs.Bool("json", false, "print a machine-readable summary instead of the checklist")
	quick := fs.Bool("quick", false, "skip the path test (repeated connections to each destination)")
	noDirectory := fs.Bool("no-directory", false, "skip every directory test, including the service account bind")
	duration := fs.Duration("duration", diag.DefaultDuration, "live capture window when an agent is running (at most 60s)")
	hideFlags(fs, legacyTransportFlag)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return &exitError{code: 0}
		}
		return &exitError{code: 2}
	}
	if fs.NArg() > 0 {
		return &exitError{code: 2, msg: "diag takes no arguments"}
	}
	if *duration < time.Second || *duration > diag.MaxDuration {
		return &exitError{code: 2, msg: "--duration must be between 1s and 60s"}
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	started := time.Now().UTC()
	outPath := *output
	if outPath == "" {
		outPath = "verifyx-agentd-diag-" + started.Format("20060102T150405Z") + ".zip"
	}
	if _, err := os.Lstat(outPath); err == nil && !*force {
		return &exitError{code: 2, msg: outPath + " already exists (use --force to overwrite)"}
	}
	flags := map[string]string{"state": path}
	fs.Visit(func(f *flag.Flag) { flags[f.Name] = f.Value.String() })

	tb := resolveTransport()
	opts := diag.Options{
		Version: version, StatePath: path, ControlPlane: os.Getenv("VERIFYX_CONTROL_PLANE"),
		BridgeConfig: *bridgeConfig, Transport: tb.Path, TransportSource: tb.Source,
		Quick: *quick, NoDirectory: *noDirectory, Duration: *duration, Flags: flags,
	}
	if !*asJSON {
		fmt.Fprintf(out, "verifyx-agentd diag %s: testing every hop this agent depends on (about 30-60 s)\n\n", version)
		opts.Progress = func(r doctor.Report) { fmt.Fprint(out, diag.StepLine(r)) }
	}
	if diagSeams != nil {
		diagSeams(&opts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res := diag.Run(ctx, opts)
	entries := res.Archive()
	size, werr := diag.WriteArchive(outPath, *force, entries, res.Finished)
	abs, err := filepath.Abs(outPath)
	if err != nil {
		abs = outPath
	}

	if *asJSON {
		s := res.Summary()
		if werr == nil {
			s.Archive = &diag.Archive{Path: abs, Bytes: size, Files: diag.Names(entries)}
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(s); err != nil {
			return &exitError{code: 2, msg: err.Error()}
		}
	} else {
		ok, warn, fail, skipped := res.Counts()
		fmt.Fprintf(out, "\nresult: %d ok, %d warning(s), %d failed, %d skipped\n", ok, warn, fail, skipped)
		if res.Cause.Hop != "" {
			fmt.Fprintf(out, "most likely cause: %s. %s\n", res.Cause.Hop, res.Cause.Summary)
		} else {
			fmt.Fprintf(out, "most likely cause: %s\n", res.Cause.Summary)
		}
		fmt.Fprintf(out, "next step: %s\n", res.Cause.Action)
		fmt.Fprintf(out, "if you suspect packet loss, run separately: %s\n", res.TracerouteHint)
		if werr == nil {
			fmt.Fprintf(out, "\narchive: %s (%d bytes, owner-only)\n", abs, size)
			for _, n := range diag.Names(entries) {
				fmt.Fprintf(out, "  %s\n", n)
			}
			fmt.Fprintln(out, "It holds no tokens, passwords, keys or directory user data, but it names this host's addresses,")
			fmt.Fprintln(out, "the directory server and the network path: share it only with VerifyX support.")
		}
	}
	if werr != nil {
		return &exitError{code: 2, msg: "could not write the archive: " + werr.Error()}
	}
	if res.Failed() {
		return &exitError{code: 1}
	}
	return nil
}
