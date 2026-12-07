// Package bundle writes the redacted support bundle: a zip an operator can
// attach to a support request.
//
// Redaction is by allow-list. Every file is built from fields chosen here
// by name, never by copying a document and deleting what looks secret. The
// bundle never reads the tunnel token, the agent credential or the bind
// password into memory:
//
//   - the state file is read with config.LoadPublic (connector id and
//     control plane URL only);
//   - the bridge config is read with bridge.LoadConfigWithoutSecrets, which
//     validates the password source but never opens the file or reads the
//     variable, and bind_dn and base_dn are replaced by a marker;
//   - doctor runs with WithSecrets false, so the bind and base-DN checks are
//     skipped;
//   - environment.txt lists which known variables are set, never values, and
//     never looks up the bind password variable;
//   - status.json and events.jsonl come from the running agent's status
//     listener, whose snapshot and event ring are themselves allow-listed;
//     event fields are filtered again here.
//
// Contents: version.txt, status.json, doctor.json, events.jsonl,
// bridge-config.redacted.json (when a bridge config is given),
// environment.txt, and, only when the agent runs at the debug log level and
// has kept some, the separate debug section debug/transport-output.log: the
// connector transport's raw output (credential masked), which is the
// transport's own words rather than the agent's allow-listed fields.
//
// Collect and WriteZip are shared with the diagnostics archive (package
// diag), which passes the doctor reports it already ran (Options.Reports;
// doctor's reports never carry a secret) instead of running doctor again.
package bundle

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

// SetMarker replaces a configured value that the bundle does not include.
const SetMarker = "[set, not included]"

// KnownEnv is the list of environment variables environment.txt reports as
// set or unset. Values are never read into the bundle.
var KnownEnv = []string{
	"VERIFYX_AGENTD_STATE", supervisor.EnvTransport, "VERIFYX_BRIDGE_CONFIG", "VERIFYX_CONTROL_PLANE",
	"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "TUNNEL_METRICS", "TUNNEL_LOGLEVEL", "TUNNEL_TRANSPORT_PROTOCOL",
}

// Options configures a bundle.
type Options struct {
	Version      string
	StatePath    string
	BridgeConfig string
	Transport    string
	// TransportSource is where Transport was found (see doctor.Options).
	TransportSource string
	// Doctor is passed to doctor.Run; the bundle sets ControlPlane,
	// ConnectorID and BridgeConfig, and forces WithSecrets false.
	Doctor doctor.Options
	// Source, when set, supplies status.json and events.jsonl directly
	// (the agent's own registry, for a bundle built by the console)
	// instead of asking the status listener.
	Source Source
	// Reports, when not nil, are the doctor checks for doctor.json, already
	// run by the caller (diag), instead of running doctor here. They must not
	// hold a secret; doctor's reports never do.
	Reports []doctor.Report
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Source is the running agent's status, read in process.
type Source interface {
	Snapshot() status.Snapshot
	Events() []status.Event
}

// WriteFile writes the bundle to path with owner-only permissions. An
// existing file is an error unless force is set.
func WriteFile(ctx context.Context, path string, force bool, opts Options) error {
	if force {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("bundle: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("bundle: %s already exists (use --force to overwrite)", path)
	}
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	werr := Write(ctx, f, opts)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(path)
		return errors.Join(werr, cerr)
	}
	return nil
}

// File describes one file of the bundle, for people deciding whether to
// build and share it (the console shows this list before the download).
type File struct {
	Name  string
	Holds string
	// When is "" for a file that is always present, otherwise when it is.
	When string
}

// Contents lists every file Write can produce, in order. A test keeps it in
// step with Write.
var Contents = []File{
	{"version.txt", "The agent version and when the bundle was made.", ""},
	{"status.json", "The status snapshot (the same as \"verifyx-agentd status --json\"): states, counters, times, the connector id, the control plane and directory host names. No tokens.", ""},
	{"events.jsonl", "Recent agent events with their allow-listed fields only (event names, result codes, durations, request ids). Never tokens, passwords, filters or DNs.", ""},
	{"doctor.json", "The diagnostic checks, run without secrets: the bind and base-DN checks are skipped. Names hosts and addresses.", ""},
	{"environment.txt", "The operating system, Go and transport versions, and which known environment variables are set (never their values).", ""},
	{"bridge-config.redacted.json", "The directory bridge config with the bind DN and base DN replaced by a marker and only the password source named.", "when the directory bridge is configured"},
	{"debug/transport-output.log", "The connector transport's raw output, credential masked.", "only when the agent runs at the debug log level"},
}

// Entry is one file of the bundle: its path inside the zip and content.
type Entry struct {
	Name    string
	Content []byte
}

// Write writes the bundle zip to w.
func Write(ctx context.Context, w io.Writer, opts Options) error {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	return WriteZip(w, Collect(ctx, opts), now().UTC())
}

// WriteZip writes entries, in order, as a zip to w (Deflate, every file
// stamped modified at stamp). The diagnostics archive uses it too.
func WriteZip(w io.Writer, entries []Entry, stamp time.Time) error {
	zw := zip.NewWriter(w)
	for _, e := range entries {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: e.Name, Method: zip.Deflate, Modified: stamp})
		if err != nil {
			return fmt.Errorf("bundle: %s: %w", e.Name, err)
		}
		if _, err := fw.Write(e.Content); err != nil {
			return fmt.Errorf("bundle: %s: %w", e.Name, err)
		}
	}
	return zw.Close()
}

// Collect builds the bundle's files (see Contents) without writing them.
// Each is built from named fields; nothing is copied and then stripped.
func Collect(ctx context.Context, opts Options) []Entry {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	stamp := now().UTC()
	pub, stateErr := loadPublic(opts.StatePath)

	files := []struct {
		name  string
		build func() []byte
	}{
		{"version.txt", func() []byte {
			return fmt.Appendf(nil, "verifyx-agentd %s\nbundle created %s\n", opts.Version, stamp.Format(time.RFC3339))
		}},
		{"status.json", func() []byte {
			if opts.Source != nil {
				s := opts.Source.Snapshot()
				return jsonDoc(&s)
			}
			return statusJSON(ctx, opts.StatePath)
		}},
		{"events.jsonl", func() []byte {
			if opts.Source != nil {
				return encodeEvents(opts.Source.Events())
			}
			return eventsJSONL(ctx, opts.StatePath)
		}},
		{"doctor.json", func() []byte { return doctorJSON(ctx, opts, pub) }},
		{"environment.txt", func() []byte { return environment(ctx, opts, pub, stateErr) }},
	}
	if opts.BridgeConfig != "" {
		files = append(files, struct {
			name  string
			build func() []byte
		}{"bridge-config.redacted.json", func() []byte { return redactedBridgeConfig(opts.BridgeConfig) }})
	}
	out := make([]Entry, 0, len(files)+1)
	for _, f := range files {
		out = append(out, Entry{Name: f.name, Content: f.build()})
	}
	// The separate debug section, only when there is something in it.
	if lines := transportDebug(ctx, opts); len(lines) > 0 {
		content := DebugSectionHeader + strings.Join(lines, "\n") + "\n"
		out = append(out, Entry{Name: "debug/transport-output.log", Content: []byte(content)})
	}
	return out
}

func loadPublic(path string) (*config.Public, error) {
	if path == "" {
		return nil, errors.New("no state file path")
	}
	return config.LoadPublic(path)
}

func jsonDoc(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte(`{"note":"could not encode"}` + "\n")
	}
	return append(b, '\n')
}

func note(format string, args ...any) []byte {
	return jsonDoc(map[string]string{"note": fmt.Sprintf(format, args...)})
}

func client(statePath string) (*statusapi.Client, error) {
	if statePath == "" {
		return nil, statusapi.ErrNotRunning
	}
	creds, err := statusapi.ReadCredentials(filepath.Dir(statePath))
	if err != nil {
		return nil, err
	}
	return statusapi.NewClient(creds), nil
}

// reachError keeps only a short reason: never a path to the token file's
// content or a server message.
func reachError(err error) string {
	var se *statusapi.StatusError
	switch {
	case errors.Is(err, statusapi.ErrNotRunning):
		return "the agent is not running, or its status listener is off or unreachable"
	case errors.As(err, &se):
		return se.Error()
	default:
		return "the status listener could not be read"
	}
}

func statusJSON(ctx context.Context, statePath string) []byte {
	c, err := client(statePath)
	if err != nil {
		return note("no status: %s", reachError(err))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s, err := c.Snapshot(ctx)
	if err != nil {
		return note("no status: %s", reachError(err))
	}
	// Re-encoded from the typed snapshot: only its declared fields survive.
	return jsonDoc(s)
}

func eventsJSONL(ctx context.Context, statePath string) []byte {
	c, err := client(statePath)
	if err != nil {
		return fmt.Appendf(nil, "{\"note\":%q}\n", "no events: "+reachError(err))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	events, err := c.Events(ctx)
	if err != nil {
		return fmt.Appendf(nil, "{\"note\":%q}\n", "no events: "+reachError(err))
	}
	return encodeEvents(events)
}

// encodeEvents writes one JSON line per event, keeping only allow-listed
// fields.
func encodeEvents(events []status.Event) []byte {
	var buf bytes.Buffer
	for _, e := range events {
		fields := map[string]any{}
		for k, v := range e.Fields {
			if status.AllowedEventField(k) {
				fields[k] = v
			}
		}
		e.Fields = fields
		if len(fields) == 0 {
			e.Fields = nil
		}
		line, err := json.Marshal(e)
		if err != nil {
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func doctorJSON(ctx context.Context, opts Options, pub *config.Public) []byte {
	if opts.Reports != nil {
		return reportsJSON(opts.Reports)
	}
	d := opts.Doctor
	d.Transport, d.TransportSource = opts.Transport, opts.TransportSource
	d.BridgeConfig = opts.BridgeConfig
	d.Bridge = nil        // never a loaded config: it would hold the bind password
	d.WithSecrets = false // also: the HPKE key file is only stat-ed, never read
	if opts.StatePath != "" {
		d.StateDir, d.StatePath = filepath.Dir(opts.StatePath), opts.StatePath
	}
	if pub != nil {
		d.ControlPlane = pub.ControlPlane
		d.ConnectorID = pub.ConnectorID
	}
	return reportsJSON(doctor.Run(ctx, d))
}

func reportsJSON(reports []doctor.Report) []byte {
	ok := true
	for _, r := range reports {
		if r.Failed() {
			ok = false
		}
	}
	return jsonDoc(map[string]any{"checks": reports, "ok": ok})
}

// redactedBridge is the allow-listed view of a bridge config.
type redactedBridge struct {
	Listen      string          `json:"listen"`
	Issuer      string          `json:"issuer"`
	ConnectorID string          `json:"connector_id"`
	MaxPageSize int             `json:"max_page_size"`
	Timeouts    redactedTimeout `json:"timeouts"`
	LDAP        redactedLDAP    `json:"ldap"`
}

type redactedTimeout struct {
	Dial         string `json:"dial"`
	TLSHandshake string `json:"tls_handshake"`
	Operation    string `json:"operation"`
}

type redactedLDAP struct {
	URL                string   `json:"url"`
	StartTLS           bool     `json:"start_tls"`
	TLSMode            string   `json:"tls_mode"`
	ServerName         string   `json:"server_name"`
	CAFileSet          bool     `json:"ca_file_set"`
	BindDN             string   `json:"bind_dn"`
	BindPasswordSource string   `json:"bind_password_source"`
	BaseDN             string   `json:"base_dn"`
	AllowedAttributes  []string `json:"allowed_attributes"`
}

func redactedBridgeConfig(path string) []byte {
	cfg, err := bridge.LoadConfigWithoutSecrets(path)
	if err != nil {
		// Validation errors name fields and paths, never values.
		return note("bridge config did not validate: %s", err.Error())
	}
	marker := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return ""
		}
		return SetMarker
	}
	source := "file"
	if cfg.LDAP.BindPasswordEnv != "" {
		source = "environment"
	}
	return jsonDoc(redactedBridge{
		Listen:      cfg.Listen,
		Issuer:      cfg.Issuer,
		ConnectorID: cfg.ConnectorID,
		MaxPageSize: cfg.MaxPageSize,
		Timeouts: redactedTimeout{
			Dial:         time.Duration(cfg.Timeouts.Dial).String(),
			TLSHandshake: time.Duration(cfg.Timeouts.TLSHandshake).String(),
			Operation:    time.Duration(cfg.Timeouts.Operation).String(),
		},
		LDAP: redactedLDAP{
			URL:                cfg.LDAP.URL,
			StartTLS:           cfg.LDAP.StartTLS,
			TLSMode:            cfg.LDAP.TLSMode(),
			ServerName:         cfg.LDAP.EffectiveServerName(),
			CAFileSet:          cfg.LDAP.CAFile != "",
			BindDN:             marker(cfg.LDAP.BindDN),
			BindPasswordSource: source,
			BaseDN:             marker(cfg.LDAP.BaseDN),
			AllowedAttributes:  cfg.LDAP.AllowedAttributes,
		},
	})
}

func environment(ctx context.Context, opts Options, pub *config.Public, stateErr error) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "os/arch: %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "go: %s\n", runtime.Version())
	if v, err := supervisor.Version(ctx, opts.Transport); err != nil {
		b.WriteString("connector transport: unknown (not runnable)\n")
	} else {
		fmt.Fprintf(&b, "connector transport: %s\n", v)
	}
	switch {
	case pub != nil:
		fmt.Fprintf(&b, "state file: present (connector %s)\n", pub.ConnectorID)
	case stateErr != nil:
		b.WriteString("state file: not readable\n")
	}
	if opts.BridgeConfig != "" {
		b.WriteString("bridge config: given\n")
	} else {
		b.WriteString("bridge config: not given\n")
	}
	b.WriteString("environment variables (names only; values are never included):\n")
	for _, name := range KnownEnv {
		state := "unset"
		if _, ok := os.LookupEnv(name); ok {
			state = "set"
		}
		fmt.Fprintf(&b, "  %s: %s\n", name, state)
	}
	if supervisor.LegacySettingInUse() {
		b.WriteString("  (a deprecated transport path variable is also set; use " + supervisor.EnvTransport + ")\n")
	}
	return []byte(b.String())
}

// DebugSectionHeader opens debug/transport-output.log.
const DebugSectionHeader = "# Debug section: raw output of the connector transport, kept because the\n" +
	"# agent runs with --log-level debug. These lines are the transport's own\n" +
	"# words, not the agent's redacted fields. Review them before you share the bundle.\n"

// transportDebug returns the raw transport lines the running agent kept
// (none unless it runs at the debug log level).
func transportDebug(ctx context.Context, opts Options) []string {
	if opts.Source != nil {
		if d, ok := opts.Source.(statusapi.TransportDebug); ok {
			return d.TransportDebugLines()
		}
		return nil
	}
	c, err := client(opts.StatePath)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lines, err := c.TransportDebugLines(ctx)
	if err != nil {
		return nil
	}
	return lines
}
