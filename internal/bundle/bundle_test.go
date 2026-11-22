package bundle

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

// Recognisable fake secrets, one per secret-bearing field.
const (
	fakeTunnelToken = "FAKE-TUNNEL-TOKEN-7f3a91"
	fakeAgentToken  = "FAKE-AGENT-TOKEN-9c1d22"
	fakeBindPWFile  = "FAKE-BIND-PASSWORD-FILE-55e1"
	fakeBindPWEnv   = "FAKE-BIND-PASSWORD-ENV-81aa"
	fakeBindDN      = "CN=FAKE-BIND-DN-SECRET,OU=Svc,DC=corp,DC=example"
	fakeBaseDN      = "OU=FAKE-BASE-DN-SECRET,DC=corp,DC=example"
	fakeProxyCred   = "FAKE-PROXY-PASSWORD-3b"
	fakeLogSecret   = "FAKE-LOGGED-SECRET-0e"
)

var allSecrets = []string{fakeTunnelToken, fakeAgentToken, fakeBindPWFile, fakeBindPWEnv, fakeBindDN, fakeBaseDN,
	"FAKE-BIND-DN-SECRET", "FAKE-BASE-DN-SECRET", fakeProxyCred, fakeLogSecret}

type fixture struct {
	statePath  string
	bridgePath string
	statusTok  string
}

func newFixture(t *testing.T, passwordFromEnv bool) fixture {
	t.Helper()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state", "state.json")
	if err := config.Save(statePath, &config.State{
		ConnectorID: "conn_abc", TunnelToken: fakeTunnelToken, AgentToken: fakeAgentToken,
		ControlPlane: "https://127.0.0.1:1",
	}); err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(dir, "bind.pw")
	if err := os.WriteFile(pwFile, []byte(fakeBindPWFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ldap := map[string]any{
		"url":     "ldaps://127.0.0.1:1",
		"bind_dn": fakeBindDN,
		"base_dn": fakeBaseDN,
	}
	if passwordFromEnv {
		t.Setenv("VERIFYX_BUNDLE_TEST_PW", fakeBindPWEnv)
		ldap["bind_password_env"] = "VERIFYX_BUNDLE_TEST_PW"
	} else {
		ldap["bind_password_file"] = pwFile
	}
	raw, _ := json.Marshal(map[string]any{
		"issuer": "https://127.0.0.1:1", "connector_id": "conn_abc", "ldap": ldap,
		"timeouts": map[string]string{"dial": "1s", "tls_handshake": "1s", "operation": "1s"},
	})
	bridgePath := filepath.Join(dir, "bridge.json")
	if err := os.WriteFile(bridgePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://agent:"+fakeProxyCred+"@127.0.0.1:1")
	t.Setenv("NO_PROXY", "127.0.0.1")
	return fixture{statePath: statePath, bridgePath: bridgePath}
}

// startAgent runs a real status listener beside the fixture's state file,
// with a registry whose log handler received a careless secret.
func startAgent(t *testing.T, f fixture) string {
	t.Helper()
	reg := status.New(status.Config{Version: "9.9.9", ConnectorID: "conn_abc", ControlPlane: "https://127.0.0.1:1", StatePath: f.statePath})
	log := slog.New(reg.LogHandler(slog.NewJSONHandler(io.Discard, nil)))
	log.Warn("careless_event", "token", fakeTunnelToken, "password", fakeBindPWFile, "dn", fakeBindDN,
		"authorization", "Bearer "+fakeAgentToken, "filter", "(cn="+fakeLogSecret+")", "reason", "kept_reason")
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := statusapi.NewServer(ln, filepath.Dir(f.statePath), reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	creds, err := statusapi.ReadCredentials(filepath.Dir(f.statePath))
	if err != nil {
		t.Fatal(err)
	}
	return creds.Token
}

func build(t *testing.T, f fixture) (map[string][]byte, []byte) {
	t.Helper()
	var buf bytes.Buffer
	err := Write(context.Background(), &buf, Options{
		Version: "9.9.9", StatePath: f.statePath, BridgeConfig: f.bridgePath,
		Cloudflared: filepath.Join(t.TempDir(), "no-such-cloudflared"),
		Doctor:      doctor.Options{SkipEgress: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[zf.Name] = b
	}
	return files, raw
}

func assertNoSecrets(t *testing.T, files map[string][]byte, raw []byte, extra ...string) {
	t.Helper()
	for _, s := range append(append([]string{}, allSecrets...), extra...) {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("raw zip contains %q", s)
		}
		for name, content := range files {
			if bytes.Contains(content, []byte(s)) || strings.Contains(name, s) {
				t.Errorf("%s contains %q:\n%s", name, s, content)
			}
		}
	}
}

func TestBundleWithRunningAgentHasNoSecrets(t *testing.T) {
	for _, fromEnv := range []bool{false, true} {
		t.Run(map[bool]string{false: "password file", true: "password env"}[fromEnv], func(t *testing.T) {
			f := newFixture(t, fromEnv)
			statusToken := startAgent(t, f)
			files, raw := build(t, f)

			want := []string{"version.txt", "status.json", "doctor.json", "events.jsonl", "bridge-config.redacted.json", "environment.txt"}
			if len(files) != len(want) {
				t.Fatalf("files = %v", keys(files))
			}
			for _, name := range want {
				if _, ok := files[name]; !ok {
					t.Fatalf("missing %s", name)
				}
			}
			assertNoSecrets(t, files, raw, statusToken)

			var snap status.Snapshot
			if err := json.Unmarshal(files["status.json"], &snap); err != nil || snap.Agent.ConnectorID != "conn_abc" || snap.Agent.Version != "9.9.9" {
				t.Fatalf("status.json = %s (%v)", files["status.json"], err)
			}
			if !bytes.Contains(files["events.jsonl"], []byte(`"careless_event"`)) || !bytes.Contains(files["events.jsonl"], []byte("kept_reason")) {
				t.Fatalf("events.jsonl = %s", files["events.jsonl"])
			}
			var red redactedBridge
			if err := json.Unmarshal(files["bridge-config.redacted.json"], &red); err != nil {
				t.Fatal(err)
			}
			if red.LDAP.BindDN != SetMarker || red.LDAP.BaseDN != SetMarker || red.ConnectorID != "conn_abc" || red.LDAP.TLSMode != "ldaps" {
				t.Fatalf("redacted = %+v", red)
			}
			wantSource := map[bool]string{false: "file", true: "environment"}[fromEnv]
			if red.LDAP.BindPasswordSource != wantSource {
				t.Fatalf("source = %q", red.LDAP.BindPasswordSource)
			}
			var doc struct {
				Checks []doctor.Report `json:"checks"`
			}
			if err := json.Unmarshal(files["doctor.json"], &doc); err != nil || len(doc.Checks) == 0 {
				t.Fatalf("doctor.json = %s", files["doctor.json"])
			}
			for _, c := range doc.Checks {
				if (c.Name == "ldap_bind" || c.Name == "ldap_base_dn") && c.Status != doctor.StatusSkipped {
					t.Fatalf("%s ran in the bundle: %+v", c.Name, c)
				}
			}
			env := string(files["environment.txt"])
			if !strings.Contains(env, "HTTPS_PROXY: set") || !strings.Contains(env, "go: "+runtime.Version()) {
				t.Fatalf("environment.txt = %s", env)
			}
			if fromEnv && os.Getenv("VERIFYX_BUNDLE_TEST_PW") != fakeBindPWEnv {
				t.Fatal("the bundle read and cleared the bind password variable")
			}
		})
	}
}

func TestBundleWithoutRunningAgent(t *testing.T) {
	f := newFixture(t, false)
	files, raw := build(t, f)
	assertNoSecrets(t, files, raw)
	if !bytes.Contains(files["status.json"], []byte("not running")) || !bytes.Contains(files["events.jsonl"], []byte("not running")) {
		t.Fatalf("status = %s events = %s", files["status.json"], files["events.jsonl"])
	}
}

func TestWriteFilePermissionsAndOverwrite(t *testing.T) {
	f := newFixture(t, false)
	out := filepath.Join(t.TempDir(), "bundle.zip")
	opts := Options{Version: "1", StatePath: f.statePath, Doctor: doctor.Options{SkipEgress: true},
		Cloudflared: filepath.Join(t.TempDir(), "none")}
	if err := WriteFile(context.Background(), out, false, opts); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
	if err := WriteFile(context.Background(), out, false, opts); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("overwrite without force: %v", err)
	}
	if err := WriteFile(context.Background(), out, true, opts); err != nil {
		t.Fatalf("overwrite with force: %v", err)
	}
}

func TestRedactedBridgeConfigInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"issuer":"https://x","ldap":{"bind_dn":"`+fakeBindDN+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := redactedBridgeConfig(path)
	if !bytes.Contains(out, []byte("did not validate")) || bytes.Contains(out, []byte("FAKE")) {
		t.Fatalf("out = %s", out)
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
