package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/console"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

var consolePaths = []string{"/", "/login", "/logout", "/checks", "/checks/run", "/routes", "/routes/sync",
	"/directory", "/directory/test", "/directory/lookup", "/directory/certificate", "/config", "/logs", "/bundle", "/static/console.css"}

// TestConsoleIsSeparateFromBridgeAndStatus: neither the bridge nor the status
// listener serves a console path (the console's own test proves it serves no
// /v1/*, /status or /events).
func TestConsoleIsSeparateFromBridgeAndStatus(t *testing.T) {
	bridgeHandler := testBridgeHandler(t)
	reg := status.New(status.Config{})
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	statusSrv, err := statusapi.NewServer(ln, t.TempDir(), reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	creds, _ := statusapi.ReadCredentials(filepath.Dir(statusSrv.TokenPath()))
	for _, p := range consolePaths {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			w := httptest.NewRecorder()
			bridgeHandler.ServeHTTP(w, httptest.NewRequest(m, p, strings.NewReader("")))
			if w.Code != http.StatusNotFound {
				t.Errorf("bridge %s %s = %d", m, p, w.Code)
			}
			r := httptest.NewRequest(m, p, strings.NewReader(""))
			r.Host = statusSrv.Addr()
			r.Header.Set("Authorization", "Bearer "+creds.Token)
			w = httptest.NewRecorder()
			statusSrv.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
				t.Errorf("status listener %s %s = %d", m, p, w.Code)
			}
			if strings.Contains(w.Body.String(), "<html") {
				t.Errorf("status listener served console HTML for %s", p)
			}
		}
	}
}

func TestConsoleURLCommand(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	err := cmdConsole([]string{"url", "--state", statePath}, io.Discard)
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != 2 || !strings.Contains(exit.msg, "not running or not enabled") || !strings.Contains(exit.msg, "--console-listen") {
		t.Fatalf("no console: %v", err)
	}
	if err := cmdConsole(nil, io.Discard); !errors.As(err, &exit) || exit.code != 2 {
		t.Fatalf("no subcommand: %v", err)
	}

	ln, err := console.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv, err := console.New(ln, dir, console.Deps{
		Status:      status.New(status.Config{}),
		Routes:      func() []allowlist.Route { return nil },
		SyncRoutes:  func(context.Context) error { return nil },
		RunChecks:   func(context.Context) []doctor.Report { return nil },
		WriteBundle: func(context.Context, io.Writer) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdConsole([]string{"url", "--state", statePath}, &out); err != nil {
		t.Fatal(err)
	}
	creds, _ := console.ReadCredentials(dir)
	if !strings.Contains(out.String(), "http://"+srv.Addr()+"/") || !strings.Contains(out.String(), creds.Code) {
		t.Fatalf("output = %s", out.String())
	}
}

func TestRoutesCommand(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	var out bytes.Buffer
	if err := cmdRoutes([]string{"--state", statePath}, &out); err != nil || !strings.Contains(out.String(), "no routes are allowed") {
		t.Fatalf("empty: %v %s", err, out.String())
	}
	doc := map[string]allowlist.Route{"crm": {RouteName: "crm", Upstream: "http://10.0.0.5:8080", Kind: "agent", Allow: allowlist.Allow{Methods: []string{"GET"}},
		RequiredGrantScopes: []string{"crm.read"}, VpcType: "private"}}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := cmdRoutes([]string{"--state", statePath}, &out); err != nil || !strings.Contains(out.String(), "crm") || !strings.Contains(out.String(), "methods=GET") ||
		!strings.Contains(out.String(), "scopes=crm.read vpc_type=private") {
		t.Fatalf("list: %v %s", err, out.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "routes.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	var exit *exitError
	if err := cmdRoutes([]string{"--state", statePath}, &out); !errors.As(err, &exit) || exit.code != 1 || !strings.Contains(out.String(), "unreadable") {
		t.Fatalf("broken: %v %s", err, out.String())
	}
}

func writeBridgeConfig(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("CLI-FAKE-BIND-PW"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"issuer": "https://issuer.example", "connector_id": "conn_abc",
		"timeouts": map[string]string{"dial": "1s", "tls_handshake": "1s", "operation": "1s"},
		"ldap":     map[string]any{"url": "ldaps://127.0.0.1:1", "bind_dn": "CN=CLI-FAKE-BIND-DN,DC=example", "bind_password_file": pw, "base_dn": "DC=example"},
	})
	path := filepath.Join(dir, "bridge.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, pw
}

func TestConfigShowHidesSecrets(t *testing.T) {
	path, pw := writeBridgeConfig(t)
	var out bytes.Buffer
	if err := cmdConfig([]string{"show", "--bridge-config", path, "--state", filepath.Join(t.TempDir(), "s.json")}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "CLI-FAKE-BIND-PW") || strings.Contains(text, "CLI-FAKE-BIND-DN") || strings.Contains(text, pw) {
		t.Fatalf("secret shown:\n%s", text)
	}
	for _, want := range []string{"ldap.bind_dn:            set", "bind password:           file", "ldap.base_dn:            DC=example"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
}

func TestDirectoryCommandRefusesBeforeTheDirectory(t *testing.T) {
	path, _ := writeBridgeConfig(t)
	var exit *exitError
	err := cmdDirectory([]string{"test", "--bridge-config", path, "--filter", "(unicodePwd=*)"}, io.Discard)
	if !errors.As(err, &exit) || exit.code != 2 || exit.msg != "refused: filter_attribute_not_allowed" {
		t.Fatalf("disallowed filter: %v", err)
	}
	err = cmdDirectory([]string{"lookup", "--bridge-config", path, "--attribute", "memberOf", "--value", "x"}, io.Discard)
	if !errors.As(err, &exit) || exit.code != 2 || exit.msg != "refused: lookup_attribute_not_allowed" {
		t.Fatalf("disallowed attribute: %v", err)
	}
	// A valid query against an unreachable directory is a directory error.
	err = cmdDirectory([]string{"test", "--bridge-config", path}, io.Discard)
	if !errors.As(err, &exit) || exit.code != 1 || !strings.HasPrefix(exit.msg, "directory error: ") {
		t.Fatalf("unreachable: %v", err)
	}
}

// Every "config show" line, the state file's included, has its value in
// the same column.
func TestConfigShowAlignsEveryLine(t *testing.T) {
	path, _ := writeBridgeConfig(t)
	state := filepath.Join(t.TempDir(), "s.json")
	for _, args := range [][]string{{"show", "--state", state}, {"show", "--bridge-config", path, "--state", state}} {
		var out bytes.Buffer
		if err := cmdConfig(args, &out); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimRight(out.String(), "\n"), "\n") {
			label, _, ok := strings.Cut(line, ":")
			if !ok || len(label) > 23 || len(line) < 26 || strings.TrimSpace(line[len(label)+1:25]) != "" || line[25] == ' ' {
				t.Fatalf("misaligned line %q in\n%s", line, out.String())
			}
		}
	}
}

// TestAgentExecutable: the console's sign-in command gets this program's
// absolute path, or "" (the bare name) when the platform cannot say.
func TestAgentExecutable(t *testing.T) {
	orig := osExecutable
	t.Cleanup(func() { osExecutable = orig })

	exe := filepath.Join(t.TempDir(), "my agent", "verifyx-agentd")
	if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	osExecutable = func() (string, error) { return exe, nil }
	got := agentExecutable()
	want, _ := filepath.EvalSymlinks(exe)
	if got != want || !filepath.IsAbs(got) {
		t.Errorf("agentExecutable() = %q, want %q", got, want)
	}

	osExecutable = func() (string, error) { return "", errors.New("unsupported") }
	if got := agentExecutable(); got != "" {
		t.Errorf("agentExecutable() on error = %q, want empty", got)
	}

	osExecutable = orig
	if got := agentExecutable(); got == "" || !filepath.IsAbs(got) {
		t.Errorf("agentExecutable() for the test binary = %q", got)
	}
}
