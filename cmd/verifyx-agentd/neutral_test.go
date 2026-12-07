package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/enroll"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/supervisor"
)

// upstreamName matches the upstream project's and company's name in any
// case, and the transport's product names ("Argo Tunnel", and the
// "argotunnel"/"cftunnel" forms used in its domains). No default,
// customer-facing output may contain them. Allowed elsewhere:
// THIRD_PARTY_NOTICES, third_party/ (the upstream licence and pinned
// checksums), the build files (Dockerfile, .github/), AGENTS.md's
// contributor note and Go source identifiers.
var upstreamName = regexp.MustCompile(`(?i)cloudflare|argo\s*tunnel|cftunnel`)

// endpointHosts are the host names of the connector network endpoints the
// transport dials. They contain the transport's product name ("argotunnel").
//
// Owner decision (6 Dec 2026, issue #16): these exact host names may appear
// in two places, because firewall teams need them to allow the traffic:
//   - README.md, section "## Network requirements" (the firewall table);
//   - doctor output: the Detail of the tunnel_tcp/tunnel_udp checks, shown
//     in --json and --verbose only (diag reports the same endpoints the same
//     way). The default text output shows only the neutral edge-N labels.
//
// This is not a loosening of the rule: the upstream product and company name
// may still not appear on any product surface, and the host names may appear
// nowhere else. A new or changed host name needs an owner decision and an
// update here.
var endpointHosts = []string{"region1.v2.argotunnel.com", "region2.v2.argotunnel.com"}

// withoutEndpointHosts removes the allow-listed endpoint host names from text
// so that assertNeutral checks the rest. Use it only for the places listed on
// endpointHosts.
func withoutEndpointHosts(text string) string {
	for _, h := range endpointHosts {
		text = strings.ReplaceAll(text, h, "[connector network endpoint]")
	}
	return text
}

func assertNeutral(t *testing.T, where, text string) {
	t.Helper()
	if loc := upstreamName.FindStringIndex(text); loc != nil {
		start := max(loc[0]-60, 0)
		end := min(loc[1]+60, len(text))
		t.Errorf("%s names the upstream project: ...%s...", where, text[start:end])
	}
}

// captureStderr runs f with os.Stderr redirected and returns what it wrote.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	func() {
		defer func() { os.Stderr = orig }()
		f()
	}()
	_ = w.Close()
	return string(<-done)
}

func TestNoUpstreamNameInHelp(t *testing.T) {
	assertNeutral(t, "usage", usageText)
	var out bytes.Buffer
	commands := map[string]func(){
		"enroll":           func() { _ = cmdEnroll([]string{"-help"}) },
		"run":              func() { _ = cmdRun([]string{"-help"}) },
		"status":           func() { _ = cmdStatus([]string{"-help"}, &out) },
		"doctor":           func() { _ = cmdDoctor([]string{"-help"}) },
		"bundle":           func() { _ = cmdBundle([]string{"-help"}) },
		"diag":             func() { _ = cmdDiag([]string{"-help"}, &out) },
		"console url":      func() { _ = cmdConsole([]string{"url", "-help"}, &out) },
		"routes":           func() { _ = cmdRoutes([]string{"-help"}, &out) },
		"events":           func() { _ = cmdEvents([]string{"-help"}, &out) },
		"directory test":   func() { _ = cmdDirectory([]string{"test", "-help"}, &out) },
		"directory lookup": func() { _ = cmdDirectory([]string{"lookup", "-help"}, &out) },
		"directory verify": func() { _ = cmdDirectory([]string{"verify", "-help"}, &out) },
		"bridge key show":  func() { _ = cmdBridge([]string{"key", "show", "-help"}, &out) },
		"bridge key rotate": func() {
			_ = cmdBridge([]string{"key", "rotate", "-help"}, &out)
		},
		"config show": func() { _ = cmdConfig([]string{"show", "-help"}, &out) },
	}
	for name, run := range commands {
		help := captureStderr(t, run) + out.String()
		out.Reset()
		if !strings.Contains(help, "Usage of") {
			t.Errorf("%s: no help printed: %q", name, help)
		}
		assertNeutral(t, name+" -help", help)
		for _, hidden := range []string{"-token-file", "-token ", "-" + legacyTransportFlag} {
			if strings.Contains(help, hidden) {
				t.Errorf("%s -help lists the hidden alias %q", name, hidden)
			}
		}
	}
}

func TestNoUpstreamNameInStatusOutput(t *testing.T) {
	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc", ControlPlane: "https://cp.example"})
	reg.SetTransportVersion("2026.11.1")
	snap := reg.Snapshot()
	every := []string{status.ReasonTunnelStopped, status.ReasonTunnelNotRunning, status.ReasonTunnelNotReady,
		status.ReasonTunnelReadinessUnknown, status.ReasonHeartbeatFailing, status.ReasonRoutesFailClosed,
		status.ReasonLDAPUnreachable, status.ReasonJWKSUnavailable, status.ReasonClockSkew}
	snap.Overall.Reasons = every
	var text bytes.Buffer
	writeStatusText(&text, &snap, time.Now())
	assertNeutral(t, "status text", text.String())
	for _, code := range every {
		e := status.Explain(code)
		assertNeutral(t, "explanation "+code, e.Summary+" "+e.Action)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	assertNeutral(t, "status --json", string(raw))
	if !strings.Contains(string(raw), `"transport_version":"2026.11.1"`) {
		t.Errorf("status --json lacks transport_version: %s", raw)
	}
}

func TestNoUpstreamNameInConsoleTemplatesBundleOrDocs(t *testing.T) {
	root := filepath.Join("..", "..")
	// The templates and the embedded stylesheets (including the third-party
	// one) are served to the customer's browser.
	scanned := 0
	for _, dir := range []string{"templates", "static"} {
		err := filepath.WalkDir(filepath.Join(root, "internal", "console", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			scanned++
			assertNeutral(t, p, string(b))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 3 {
		t.Fatalf("scanned only %d console files", scanned)
	}
	assertNeutral(t, "bundle debug header", bundle.DebugSectionHeader)
	assertNeutral(t, "bundle environment names", strings.Join(bundle.KnownEnv, " "))
	for _, doc := range []string{"SECURITY.md", "THREAT-MODEL.md"} {
		b, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatal(err)
		}
		assertNeutral(t, doc, string(b))
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	// The endpoint host names are allowed in the firewall section only.
	rest, network := markdownSection(t, string(readme), "## Network requirements")
	assertNeutral(t, "README.md outside Network requirements", rest)
	assertNeutral(t, "README.md Network requirements", withoutEndpointHosts(network))
	for _, h := range endpointHosts {
		if !strings.Contains(network, h) {
			t.Errorf("README.md Network requirements does not list %s", h)
		}
	}
	// AGENTS.md may name the upstream project only in its contributor note.
	b, err := os.ReadFile(filepath.Join(root, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := markdownSection(t, string(b), "## Implementation note for contributors")
	assertNeutral(t, "AGENTS.md outside the contributor note", before)
}

// markdownSection splits doc into the section that starts with heading (up to
// the next "## " heading) and everything else.
func markdownSection(t *testing.T, doc, heading string) (rest, section string) {
	t.Helper()
	before, after, ok := strings.Cut(doc, heading)
	if !ok {
		t.Fatalf("no %q section", heading)
	}
	section = after
	if i := strings.Index(after, "\n## "); i >= 0 {
		section = after[:i]
		before += after[i:]
	}
	return before, section
}

// TestEndpointHostsOnlyInDoctorDetail pins doctor's endpoints to the
// allow-list and checks that the default text output still hides them.
func TestEndpointHostsOnlyInDoctorDetail(t *testing.T) {
	var reports []doctor.Report
	for _, e := range doctor.Endpoints() {
		if !slices.Contains(endpointHosts, e.Host) {
			t.Errorf("doctor dials %s, which is not in endpointHosts (needs an owner decision)", e.Host)
		}
		assertNeutral(t, "doctor endpoint label", e.Label)
		reports = append(reports, doctor.Report{Name: "tunnel_tcp:" + e.Label, OK: true, Status: doctor.StatusOK,
			Detail: "reachable: " + e.Host + ":" + e.Port, Summary: "reachable"})
	}
	if len(reports) == 0 {
		t.Fatal("doctor lists no connector network endpoints")
	}
	var plain, verbose, js bytes.Buffer
	for _, out := range []struct {
		w               *bytes.Buffer
		asJSON, verbose bool
	}{{&plain, false, false}, {&verbose, false, true}, {&js, true, false}} {
		if err := writeDoctorReport(out.w, reports, out.asJSON, out.verbose); err != nil {
			t.Fatal(err)
		}
	}
	assertNeutral(t, "doctor text", plain.String())
	assertNeutral(t, "doctor --verbose", withoutEndpointHosts(verbose.String()))
	assertNeutral(t, "doctor --json", withoutEndpointHosts(js.String()))
}

func TestDeprecationNotesNameNoUpstreamProject(t *testing.T) {
	var buf bytes.Buffer
	orig := deprecationOut
	deprecationOut = &buf
	t.Cleanup(func() { deprecationOut = orig })
	deprecationNotes.Clear()
	t.Cleanup(deprecationNotes.Clear)
	t.Setenv("VERIFYX_CLOUDFLARED", filepath.Join(t.TempDir(), "x"))
	fs := newTestFlagSet()
	resolve := transportFlags(fs, "x")
	if err := fs.Parse([]string{"-" + legacyTransportFlag, "/opt/x"}); err != nil {
		t.Fatal(err)
	}
	resolve()
	resolve() // once per process
	got := buf.String()
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, "--transport") || !strings.Contains(got, "VERIFYX_TRANSPORT") {
		t.Fatalf("notes = %q", got)
	}
	assertNeutral(t, "deprecation notes", got)
}

// enrollServer answers the enroll call with body and records the request.
func enrollServer(t *testing.T, body string) (*httptest.Server, *[]byte) {
	t.Helper()
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

const (
	enrollCode   = "vxe_0123456789abcdef0123456789abcdef"
	legacyEnroll = "eyJhIjoiRkFLRS1MRUdBQ1ktMDAwMSJ9"
)

// runEnroll enrolls entered against a control plane answering body. path is
// the state file, which exists only on success.
func runEnroll(t *testing.T, entered, body string) (state *config.State, path, out, logs string, err error) {
	t.Helper()
	srv, _ := enrollServer(t, body)
	path = filepath.Join(t.TempDir(), "state.json")
	var stdout, logBuf bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(orig) })
	stderr := captureStderr(t, func() {
		err = enrollAndSave(context.Background(), srv.URL, entered, path, &stdout)
	})
	if err == nil {
		state, err = config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	return state, path, stdout.String() + stderr, logBuf.String(), err
}

func assertNoSecrets(t *testing.T, text string) {
	t.Helper()
	for _, secret := range []string{enrollCode, legacyEnroll, "FAKE-TRANSPORT-0001", "FAKE-AGENT-0001"} {
		if strings.Contains(text, secret) {
			t.Fatalf("output, log or error contains a secret: %q", text)
		}
	}
}

func TestEnrollStoresTheTransportTokenNotTheCode(t *testing.T) {
	st, _, out, logs, err := runEnroll(t, enrollCode, `{"connector_id":"conn_1","agent_token":"FAKE-AGENT-0001","transport_token":"FAKE-TRANSPORT-0001"}`)
	if err != nil {
		t.Fatal(err)
	}
	if st.TunnelToken != "FAKE-TRANSPORT-0001" || st.AgentToken != "FAKE-AGENT-0001" {
		t.Fatal("state does not hold the issued credentials")
	}
	assertNoSecrets(t, out+logs)
	if !strings.Contains(out, "enrolled connector conn_1") {
		t.Fatalf("out = %q", out)
	}
}

// A raw transport token (what older consoles showed) is refused with the
// fixed message before any request, and nothing is written.
func TestEnrollRefusesARawTransportToken(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"connector_id":"conn_1","agent_token":"FAKE-AGENT-0001","transport_token":"FAKE-TRANSPORT-0001"}`)
	}))
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "state.json")
	var out bytes.Buffer
	err := enrollAndSave(context.Background(), srv.URL, legacyEnroll, path, &out)
	if !errors.Is(err, enroll.ErrNotEnrollmentCode) {
		t.Fatalf("err = %v", err)
	}
	if err.Error() != "Enrollment needs the one-time code from the console (vxe_…). Raw transport tokens are no longer accepted." {
		t.Fatalf("message = %q", err)
	}
	if calls.Load() != 0 {
		t.Fatal("a request was sent for a raw transport token")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("a state file was written")
	}
	assertNoSecrets(t, out.String()+err.Error())
	assertNeutral(t, "enroll error", err.Error())
}

// The removed --token and --token-file aliases are now unknown flags.
func TestEnrollTokenFlagsAreGone(t *testing.T) {
	for _, flagName := range []string{"-token", "--token", "-token-file", "--token-file"} {
		var err error
		stderr := captureStderr(t, func() {
			err = cmdEnroll([]string{flagName, legacyEnroll, "--control-plane", "https://cp.example"})
		})
		if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") {
			t.Errorf("%s: err = %v", flagName, err)
		}
		if strings.Contains(stderr, legacyEnroll) {
			t.Errorf("%s: the value was echoed", flagName)
		}
	}
}

// An agent enrolled by an older release with a raw transport token keeps
// running: its state file (the format the old enroll wrote, the raw token
// stored as the transport credential) loads and starts the supervisor
// exactly as run does.
func TestLegacyEnrolledStateStillLoadsForRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	legacyState := `{
  "connector_id": "conn_legacy",
  "tunnel_token": "` + legacyEnroll + `",
  "agent_token": "FAKE-AGENT-0001",
  "control_plane": "https://cp.example"
}`
	if err := localfile.WriteOwnerOnly(path, []byte(legacyState)); err != nil {
		t.Fatal(err)
	}
	st, err := config.Load(path)
	if err != nil {
		t.Fatalf("legacy state refused: %v", err)
	}
	if st.TunnelToken != legacyEnroll || st.ConnectorID != "conn_legacy" || st.AgentToken != "FAKE-AGENT-0001" {
		t.Fatalf("legacy state not read as written: connector %q", st.ConnectorID)
	}
	if _, err := supervisor.New(supervisor.Config{Transport: "verifyx-transport", TunnelToken: st.TunnelToken}); err != nil {
		t.Fatalf("supervisor refused the legacy transport credential: %v", err)
	}
}

func TestEnrollCodeWithoutTransportTokenWritesNothing(t *testing.T) {
	_, path, out, logs, err := runEnroll(t, enrollCode, `{"connector_id":"conn_1","agent_token":"FAKE-AGENT-0001"}`)
	if err == nil {
		t.Fatal("an enrollment code without a transport credential was accepted")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("a state file was written")
	}
	assertNoSecrets(t, out+logs+err.Error())
	assertNeutral(t, "enroll error", err.Error())
}

func TestEnrollRefusesAnInvalidTransportToken(t *testing.T) {
	_, path, out, logs, err := runEnroll(t, enrollCode, `{"connector_id":"conn_1","agent_token":"FAKE-AGENT-0001","transport_token":""}`)
	if err == nil {
		t.Fatal("an empty transport_token was accepted")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("a state file was written")
	}
	assertNoSecrets(t, out+logs+err.Error())
}

func newTestFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func TestDoctorTextHidesHostsUnlessVerbose(t *testing.T) {
	reports := []doctor.Report{{Name: "tunnel_tcp:edge-1", OK: true, Status: doctor.StatusOK,
		Detail: "reachable: region1.example.net:7844", Summary: "reachable"}}
	var plain, verbose bytes.Buffer
	if err := writeDoctorReport(&plain, reports, false, false); err != nil {
		t.Fatal(err)
	}
	if err := writeDoctorReport(&verbose, reports, false, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "region1") || !strings.Contains(verbose.String(), "region1.example.net:7844") {
		t.Fatalf("plain %q verbose %q", plain.String(), verbose.String())
	}
}
