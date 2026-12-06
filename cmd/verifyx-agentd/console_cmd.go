package main

// CLI equivalents of the console screens, so a headless host loses nothing:
//
//	overview      status
//	checks        doctor
//	routes        routes
//	directory     directory test / directory lookup (standalone, see below)
//	configuration config show
//	logs          events
//	bundle        bundle
//	sign-in       console url

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/console"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

// cmdConsole: "console url" prints the console address and the current
// one-time code. Exit 2 when the console is not running or not enabled.
func cmdConsole(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "url" {
		return &exitError{code: 2, msg: "usage: verifyx-agentd console url [--state <path>]"}
	}
	fs := flag.NewFlagSet("console url", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (console.token is read from its directory)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	creds, err := console.ReadCredentials(filepath.Dir(path))
	if err != nil {
		return &exitError{code: 2, msg: err.Error() + ".\nStart the agent with --console-listen 127.0.0.1:7394 (or VERIFYX_CONSOLE_LISTEN), " +
			"and run this command as an account that can read the agent's state directory."}
	}
	fmt.Fprintf(out, "console:       %s\none-time code: %s\n", creds.URL, creds.Code)
	fmt.Fprintln(out, "Open the address and enter the code. It works once; run this command again for the next one.")
	return nil
}

// osExecutable is os.Executable, replaced in tests.
var osExecutable = os.Executable

// agentExecutable is this program's own path, symlinks resolved, for the
// console's sign-in command; "" when the platform cannot say (the console
// then shows the bare program name).
func agentExecutable() string {
	exe, err := osExecutable()
	if err != nil || exe == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	return exe
}

// cmdRoutes lists the persisted route allow-list (routes.json beside the
// state file). It reads the same file the running agent writes.
func cmdRoutes(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("routes", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (routes.json is read from its directory)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	store := allowlist.NewStore(filepath.Join(filepath.Dir(path), "routes.json"))
	loadErr := store.Load()
	routes := store.Snapshot()
	sort.Slice(routes, func(i, j int) bool { return routes[i].RouteName < routes[j].RouteName })
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"routes": routes, "readable": loadErr == nil}); err != nil {
			return err
		}
	} else {
		if loadErr != nil {
			fmt.Fprintln(out, "the persisted route list is unreadable; the agent denies all routes until the next sync")
		}
		if len(routes) == 0 {
			fmt.Fprintln(out, "no routes are allowed")
		}
		for _, r := range routes {
			kind := r.Kind
			if kind == "" {
				kind = allowlist.KindAgent
			}
			line := fmt.Sprintf("%-24s %-12s %s methods=%s paths=%s", r.RouteName, kind, r.Upstream,
				orAllCLI(r.Allow.Methods), orAllCLI(r.Allow.Paths))
			if len(r.RequiredGrantScopes) > 0 {
				line += " scopes=" + strings.Join(r.RequiredGrantScopes, ",")
			}
			if r.VpcType != "" {
				line += " vpc_type=" + r.VpcType
			}
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out, "last sync time and fail-closed state: verifyx-agentd status")
	}
	if loadErr != nil {
		return &exitError{code: 1}
	}
	return nil
}

func orAllCLI(v []string) string {
	if len(v) == 0 {
		return "all"
	}
	return strings.Join(v, ",")
}

// cmdEvents prints the running agent's event ring, newest first, through
// the status listener's authenticated GET /events.
func cmdEvents(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (status.token is read from its directory)")
	level := fs.String("level", "", "only this level: debug, info, warn or error")
	event := fs.String("event", "", "only events whose name contains this text")
	asJSON := fs.Bool("json", false, "print one JSON object per line")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: err.Error()}
	}
	creds, err := statusapi.ReadCredentials(filepath.Dir(path))
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: unreachableMessage(err, filepath.Dir(path))}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	events, err := statusapi.NewClient(creds).Events(ctx)
	if err != nil {
		return &exitError{code: statusExitUnreachable, msg: unreachableMessage(err, filepath.Dir(path))}
	}
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if (*level != "" && e.Level != *level) || (*event != "" && !strings.Contains(e.Event, *event)) {
			continue
		}
		if *asJSON {
			b, _ := json.Marshal(e)
			fmt.Fprintln(out, string(b))
			continue
		}
		keys := make([]string, 0, len(e.Fields))
		for k := range e.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var fields []string
		for _, k := range keys {
			fields = append(fields, fmt.Sprintf("%s=%v", k, e.Fields[k]))
		}
		fmt.Fprintf(out, "%s %-5s %s %s\n", e.Time.UTC().Format(time.RFC3339), e.Level, e.Event, strings.Join(fields, " "))
	}
	return nil
}

// cmdDirectory runs the console's directory tools standalone from the
// bridge config: the same bridge.Server.Query / Lookup code, the same
// validation and service account, without widening the status listener.
// Results go to this terminal only.
func cmdDirectory(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "verify" {
		return cmdDirectoryVerify(args[1:], out)
	}
	if len(args) == 0 || (args[0] != "test" && args[0] != "lookup") {
		return &exitError{code: 2, msg: "usage: verifyx-agentd directory test|lookup|verify --bridge-config <path> ..."}
	}
	sub := args[0]
	fs := flag.NewFlagSet("directory "+sub, flag.ContinueOnError)
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file")
	filter := fs.String("filter", "(objectClass=*)", "test: LDAP filter (attributes must be on the allow-list)")
	scope := fs.String("scope", "sub", "test: base, one or sub")
	attribute := fs.String("attribute", "", "lookup: sign-in attribute, for example sAMAccountName")
	value := fs.String("value", "", "lookup: the value to look up")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *bridgeConfig == "" {
		return &exitError{code: 2, msg: "--bridge-config (or VERIFYX_BRIDGE_CONFIG) is required"}
	}
	cfg, err := bridge.LoadConfig(*bridgeConfig)
	if err != nil {
		return err
	}
	srv, err := bridge.New(cfg, bridge.Deps{Logger: slog.New(slog.DiscardHandler), Version: version})
	if err != nil {
		return err
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var res *bridge.QueryResult
	if sub == "test" {
		res, err = srv.Query(ctx, bridge.Query{Scope: *scope, Filter: *filter, PageSize: min(100, cfg.MaxPageSize)})
	} else {
		res, err = srv.Lookup(ctx, *attribute, *value)
	}
	if err != nil {
		code := bridge.QueryFailure(err)
		if bridge.IsRejected(err) {
			return &exitError{code: 2, msg: "refused: " + code}
		}
		return &exitError{code: 1, msg: "directory error: " + code}
	}
	writeQueryResult(out, sub, res)
	return nil
}

func writeQueryResult(out io.Writer, sub string, res *bridge.QueryResult) {
	more := ""
	if res.More {
		more = " (the directory has more)"
	}
	if sub == "lookup" {
		switch {
		case len(res.Entries) == 0:
			fmt.Fprintln(out, "no entry matches")
			return
		case len(res.Entries) > 1 || res.More:
			fmt.Fprintln(out, "more than one entry matches; showing the first")
		}
		res.Entries = res.Entries[:1]
	} else {
		fmt.Fprintf(out, "%d entries on the first page%s; showing up to 5\n", len(res.Entries), more)
		if len(res.Entries) > 5 {
			res.Entries = res.Entries[:5]
		}
	}
	for _, e := range res.Entries {
		fmt.Fprintf(out, "\ndn: %s\n", e.DN)
		for _, a := range e.Attributes {
			for _, v := range a.Values {
				fmt.Fprintf(out, "  %s: %s\n", a.Name, v)
			}
			if a.UUID != "" {
				fmt.Fprintf(out, "  %s (uuid): %s\n", a.Name, a.UUID)
			}
		}
	}
}

// cmdConfig: "config show" prints the effective bridge configuration with
// secret-bearing fields reduced to set / not set, and the file locations.
// The bind password is never read.
func cmdConfig(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "show" {
		return &exitError{code: 2, msg: "usage: verifyx-agentd config show [--bridge-config <path>] [--state <path>]"}
	}
	fs := flag.NewFlagSet("config show", flag.ContinueOnError)
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file")
	statePath := fs.String("state", "", "state file path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	row := func(label, value string) { fmt.Fprintf(out, "%-24s %s\n", label+":", value) }
	row("state file", path)
	if *bridgeConfig == "" {
		row("bridge config file", "none (bridge off)")
		return nil
	}
	cfg, err := bridge.LoadConfigWithoutSecrets(*bridgeConfig)
	if err != nil {
		return err
	}
	e := cfg.Effective()
	v := cfg.VerifySettings()
	rows := [][2]string{
		{"bridge config file", *bridgeConfig},
		{"listen", e.Listen},
		{"issuer", e.Issuer},
		{"connector_id", e.ConnectorID},
		{"max_page_size", fmt.Sprint(e.MaxPageSize)},
		{"timeouts", fmt.Sprintf("dial %s, tls_handshake %s, operation %s", e.Timeouts.Dial, e.Timeouts.TLSHandshake, e.Timeouts.Operation)},
		{"ldap.url", e.LDAP.URL},
		{"ldap.start_tls", fmt.Sprint(e.LDAP.StartTLS)},
		{"ldap.server_name", e.LDAP.ServerName},
		{"ldap.ca_file", orNotSet(e.LDAP.CAFile)},
		{"ldap.bind_dn", e.LDAP.BindDN},
		{"bind password", e.LDAP.BindPasswordSource},
		{"ldap.base_dn", e.LDAP.BaseDN},
		{"ldap.allowed_attributes", strings.Join(e.LDAP.AllowedAttributes, ", ")},
		{"dropped attributes", droppedNote(e.LDAP.DroppedSecretAttributes)},
		{"AD account state codes", trustNote(v.TrustAccountStateCodes)},
		{"login_attributes", orNotSet(strings.Join(v.LoginAttributes, ", "))},
		{"user_filter", v.UserFilter},
		{"default_attributes", strings.Join(v.DefaultAttributes, ", ")},
		{"group_name_attribute", v.GroupNameAttribute},
		{"nested_group_limit", fmt.Sprint(v.NestedGroupLimit)},
		{"auth", fmt.Sprintf("max_failures %d, failure_window %s, cooldown %s%s, max_concurrent %d, rate_per_minute %d",
			v.MaxFailures, v.FailureWindow, v.Cooldown, cooldownNote(v.CooldownSet), v.MaxConcurrent, v.RatePerMinute)},
		{"lockout", "on Active Directory max_failures is capped at the lockout threshold minus 2 (see status and doctor)"},
		{"hpke", fmt.Sprintf("previous_key_grace %s; key file %s", v.PreviousKeyGrace, filepath.Join(filepath.Dir(path), credkey.FileName))},
	}
	for _, r := range rows {
		row(r[0], r[1])
	}
	return nil
}

func cooldownNote(set bool) string {
	if set {
		return ""
	}
	return " (default; shortened to the directory's lockout duration)"
}

// droppedNote marks the secret-bearing names dropped from
// ldap.allowed_attributes (names only; they are not secret).
func droppedNote(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ") + " (secret-bearing; listed in ldap.allowed_attributes but never returned: remove them)"
}

func orNotSet(v string) string {
	if v == "" {
		return "not set"
	}
	return v
}

func trustNote(trust bool) string {
	if trust {
		return "prove the password (ldap.trust_account_state_codes true)"
	}
	return "never prove the password (ldap.trust_account_state_codes false)"
}
