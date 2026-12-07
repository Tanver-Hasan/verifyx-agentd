package bundle

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/accountref"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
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

// fakeHPKEKey is a recognisable private key in the state directory's
// bridge-hpke.key; the bundle must never read that file.
var fakeHPKEKey = base64.RawURLEncoding.EncodeToString([]byte("FAKE-HPKE-PRIVATE-KEY-0000000000"))

// fakeAccountRefKey is a recognisable key in the state directory's
// bridge-account-ref.key; the bundle must never read that file either.
var fakeAccountRefKey = base64.RawURLEncoding.EncodeToString([]byte("FAKE-ACCOUNT-REF-KEY-00000000000"))

// fakeResponseKey is a recognisable private key in the state directory's
// bridge-response.key; the bundle must never read that file either.
var fakeResponseKey = base64.RawURLEncoding.EncodeToString([]byte("FAKE-RESPONSE-SIGNING-KEY-000000"))

var allSecrets = []string{fakeTunnelToken, fakeAgentToken, fakeBindPWFile, fakeBindPWEnv, fakeBindDN, fakeBaseDN,
	"FAKE-BIND-DN-SECRET", "FAKE-BASE-DN-SECRET", fakeProxyCred, fakeLogSecret, fakeHPKEKey, fakeAccountRefKey, fakeResponseKey}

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
	keyDoc := `{"version":1,"suite":{"kem":32,"kdf":1,"aead":3},"current":{"private_key":"` + fakeHPKEKey + `","created_at":"2026-11-01T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(filepath.Dir(statePath), credkey.FileName), []byte(keyDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	refDoc := `{"version":1,"key":"` + fakeAccountRefKey + `","created_at":"2026-11-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(filepath.Dir(statePath), accountref.FileName), []byte(refDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	respDoc := `{"version":1,"alg":"ES256","current":{"private_key":"` + fakeResponseKey + `","created_at":"2026-12-01T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(filepath.Dir(statePath), respkey.FileName), []byte(respDoc), 0o600); err != nil {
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
		Transport: filepath.Join(t.TempDir(), "no-such-cloudflared"),
		Doctor:    doctor.Options{SkipEgress: true},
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
			// The account reference key is only stat-ed (file_access), never read.
			if !bytes.Contains(files["doctor.json"], []byte("file_access:"+accountref.FileName)) {
				t.Fatalf("doctor.json has no file_access report for %s", accountref.FileName)
			}
			if !bytes.Contains(files["doctor.json"], []byte("file_access:"+respkey.FileName)) {
				t.Fatalf("doctor.json has no file_access report for %s", respkey.FileName)
			}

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
			sawKey := false
			for _, c := range doc.Checks {
				if c.Name == "bridge_hpke_key" {
					sawKey = c.Status == doctor.StatusOK && strings.Contains(c.Detail, "not read")
				}
			}
			if !sawKey {
				t.Fatalf("bridge_hpke_key check missing or read the key: %s", files["doctor.json"])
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
		Transport: filepath.Join(t.TempDir(), "none")}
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

// A credential check with recognisable fake login, password and DN leaves
// none of them in the captured logs, the event ring, the status snapshot or
// the support bundle.
func TestSignInSecretsReachNoLogEventSnapshotOrBundle(t *testing.T) {
	const (
		fakeLogin = "FAKE-SIGNIN-LOGIN-a1@corp.example"
		fakePass  = "FAKE-SIGNIN-PASSWORD-b2"
		fakeDN    = "CN=FAKE-SIGNIN-DN-c3,OU=People," + ldaptest.BaseDN
	)
	ls, err := ldaptest.New()
	if err != nil {
		t.Fatal(err)
	}
	ls.ADFixture(0)
	ls.Add(&ldaptest.Entry{DN: fakeDN, Password: fakePass, Attrs: map[string][][]byte{
		"objectClass": {[]byte("user")}, "objectCategory": {[]byte("person")}, "mail": {[]byte(fakeLogin)},
	}})
	if err := ls.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	pw := filepath.Join(dir, "svc.pw")
	_ = os.WriteFile(ca, ls.CAPEM, 0o600)
	_ = os.WriteFile(pw, []byte(ldaptest.ServicePass), 0o600)
	raw, _ := json.Marshal(map[string]any{
		"issuer": "https://127.0.0.1:1", "connector_id": "conn_abc",
		"ldap": map[string]any{"url": "ldaps://" + ls.Addr(), "ca_file": ca, "bind_dn": ldaptest.ServiceDN,
			"bind_password_file": pw, "base_dn": ldaptest.BaseDN},
	})
	cfg, err := bridge.ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	reg := status.New(status.Config{Version: "9.9.9", ConnectorID: "conn_abc", ControlPlane: "https://127.0.0.1:1"})
	var logs bytes.Buffer
	log := slog.New(reg.LogHandler(slog.NewJSONHandler(&logs, nil)))
	srv, err := bridge.New(cfg, bridge.Deps{Logger: log, Reporter: reg})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, p := range []string{fakePass, "FAKE-SIGNIN-WRONG-d4"} {
		if _, err := srv.VerifyCredentials(context.Background(), bridge.VerifyRequest{Login: fakeLogin, Password: []byte(p)}); err != nil {
			t.Fatal(err)
		}
	}
	if reg.Snapshot().Bridge.Authentications.Total != 2 {
		t.Fatalf("checks not counted: %+v", reg.Snapshot().Bridge.Authentications)
	}
	events, _ := json.Marshal(reg.Events())
	snap, _ := json.Marshal(reg.Snapshot())
	var buf bytes.Buffer
	f := newFixture(t, false)
	if err := Write(context.Background(), &buf, Options{Version: "9.9.9", StatePath: f.statePath, BridgeConfig: f.bridgePath,
		Transport: filepath.Join(t.TempDir(), "none"), Source: reg, Doctor: doctor.Options{SkipEgress: true}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(events, []byte("bridge_verify_credentials")) || !bytes.Contains(events, []byte(`"result"`)) {
		t.Fatalf("per-attempt event missing from the ring: %s", events)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{"logs": logs.Bytes(), "events": events, "snapshot": snap}
	for _, zf := range zr.File {
		rc, _ := zf.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		contents["bundle/"+zf.Name] = b
	}
	if !bytes.Contains(contents["bundle/events.jsonl"], []byte("bridge_verify_credentials")) {
		t.Fatalf("bundle events miss the check: %s", contents["bundle/events.jsonl"])
	}
	for _, s := range []string{fakeLogin, fakePass, "FAKE-SIGNIN", "FAKE-SIGNIN-DN", "FAKE-SIGNIN-WRONG"} {
		for name, b := range contents {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%q found in %s", s, name)
			}
		}
	}
}

// bundleFiles writes a bundle from reg and returns its entries.
func bundleFiles(t *testing.T, reg *status.Registry) map[string]string {
	t.Helper()
	f := newFixture(t, false)
	var buf bytes.Buffer
	if err := Write(context.Background(), &buf, Options{Version: "9.9.9", StatePath: f.statePath,
		Transport: filepath.Join(t.TempDir(), "none"), Source: reg, Doctor: doctor.Options{SkipEgress: true}}); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, zf := range zr.File {
		rc, _ := zf.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		out[zf.Name] = string(b)
	}
	return out
}

func TestBundleTransportDebugSectionIsSeparate(t *testing.T) {
	reg := status.New(status.Config{Version: "9.9.9", ConnectorID: "conn_abc", ControlPlane: "https://127.0.0.1:1"})
	files := bundleFiles(t, reg)
	if _, ok := files["debug/transport-output.log"]; ok {
		t.Fatal("debug section written without debug lines")
	}
	// Outside debug/, nothing names the upstream project.
	for name, content := range files {
		if strings.Contains(strings.ToLower(content), "cloudflare") {
			t.Errorf("%s names the upstream project:\n%s", name, content)
		}
	}
	if !strings.Contains(files["environment.txt"], "connector transport: unknown") {
		t.Errorf("environment.txt: %s", files["environment.txt"])
	}

	reg.AddTransportDebugLine(`{"level":"info","message":"raw upstream words"}`)
	files = bundleFiles(t, reg)
	got := files["debug/transport-output.log"]
	if !strings.HasPrefix(got, DebugSectionHeader) || !strings.Contains(got, "raw upstream words") {
		t.Fatalf("debug section: %q", got)
	}
	for name, content := range files {
		if name != "debug/transport-output.log" && strings.Contains(content, "raw upstream words") {
			t.Errorf("raw line outside the debug section, in %s", name)
		}
	}
}

func TestContentsDescribesEveryFileWritten(t *testing.T) {
	reg := status.New(status.Config{Version: "9.9.9", ConnectorID: "conn_abc", ControlPlane: "https://127.0.0.1:1"})
	reg.AddTransportDebugLine(`{"level":"info"}`)
	f := newFixture(t, false)
	files, _ := build(t, f)
	for name := range bundleFiles(t, reg) {
		files[name] = nil
	}
	described := map[string]bool{}
	for _, c := range Contents {
		described[c.Name] = true
		if c.Holds == "" {
			t.Errorf("%s has no description", c.Name)
		}
		if _, ok := files[c.Name]; !ok {
			t.Errorf("Contents lists %s, which Write never produced here", c.Name)
		}
	}
	for name := range files {
		if !described[name] {
			t.Errorf("Write produced %s, which Contents does not describe", name)
		}
	}
}

// Collect with precomputed Reports (diag) uses them for doctor.json instead
// of running doctor, and Write equals WriteZip over Collect.
func TestCollectUsesGivenReports(t *testing.T) {
	reports := []doctor.Report{{Name: "only_this", Status: doctor.StatusOK, OK: true, Detail: "given"}}
	entries := Collect(context.Background(), Options{Version: "1.0.0", Reports: reports})
	var doc []byte
	for _, e := range entries {
		if e.Name == "doctor.json" {
			doc = e.Content
		}
	}
	if !bytes.Contains(doc, []byte(`"only_this"`)) || bytes.Contains(doc, []byte("control_plane_https")) {
		t.Fatalf("doctor.json = %s", doc)
	}
	var buf bytes.Buffer
	if err := WriteZip(&buf, entries, time.Now()); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil || len(zr.File) != len(entries) {
		t.Fatalf("%v %d", err, len(zr.File))
	}
}
