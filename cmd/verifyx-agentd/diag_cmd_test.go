package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/config"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/diag"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/statusapi"
)

// Planted values: every kind of secret, and a directory user, that must
// never reach the archive or the terminal.
const (
	plantTunnel   = "PLANT-TUNNEL-TOKEN-7f3a"
	plantAgent    = "PLANT-AGENT-TOKEN-9c1d"
	plantConsole  = "PLANT-CONSOLE-TOKEN-2b8e"
	plantProxyUsr = "PLANTPROXYUSER"
	plantProxyPw  = "PLANTPROXYPASS"
)

type diagEnv struct {
	statePath, bridgeConfig string
	secrets                 []string
	edgeHost, edgePort      string
	roots                   *x509.CertPool
	cpClient                *http.Client
}

func tcpAcceptor(t *testing.T) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

// newDiagEnv builds an enrolled state directory with a running status
// listener, a fake control plane and issuer (one TLS server), a fake
// directory and the bridge config for it.
func newDiagEnv(t *testing.T) *diagEnv {
	t.Helper()
	signKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/jwks.json") {
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &signKey.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(cp.Close)
	roots := x509.NewCertPool()
	roots.AddCert(cp.Certificate())

	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "state.json")
	if err := config.Save(statePath, &config.State{ConnectorID: "conn_diag", TunnelToken: plantTunnel, AgentToken: plantAgent, ControlPlane: cp.URL}); err != nil {
		t.Fatal(err)
	}
	if err := localfile.WriteOwnerOnly(filepath.Join(stateDir, "console.token"), []byte(`{"code":"`+plantConsole+`"}`)); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(stateDir, "routes.json"), []byte(`{"wiki":{"route_name":"wiki","upstream":"http://wiki.corp.example","kind":"agent"}}`), 0o600)
	ring, err := credkey.LoadOrCreate(filepath.Join(stateDir, credkey.FileName), credkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_ = ring
	var keyFile struct {
		Current struct {
			PrivateKey string `json:"private_key"`
		} `json:"current"`
	}
	raw, _ := os.ReadFile(filepath.Join(stateDir, credkey.FileName))
	if err := json.Unmarshal(raw, &keyFile); err != nil || keyFile.Current.PrivateKey == "" {
		t.Fatalf("key file: %v", err)
	}

	// A running agent: the status listener writes status.token.
	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_diag", ControlPlane: cp.URL, StatePath: statePath})
	reg.EnableBridge(status.BridgeInfo{Listen: "127.0.0.1:7391", LDAPTLSMode: "ldaps", LDAPServerName: "127.0.0.1"}, nil)
	slog.New(reg.LogHandler(slog.DiscardHandler)).Info("agentd_started", "event", "agentd_started", "connector_id", "conn_diag")
	ln, err := statusapi.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ssrv, err := statusapi.NewServer(ln, stateDir, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ssrv.Serve(ctx) }()
	creds, err := statusapi.ReadCredentials(stateDir)
	if err != nil {
		t.Fatal(err)
	}

	ls, err := ldaptest.New()
	if err != nil {
		t.Fatal(err)
	}
	ls.ADFixture(0)
	if err := ls.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	ca := filepath.Join(stateDir, "ldap-ca.pem")
	pw := filepath.Join(stateDir, "bind.pw")
	_ = os.WriteFile(ca, ls.CAPEM, 0o600)
	_ = localfile.WriteOwnerOnly(pw, []byte(ldaptest.ServicePass))
	cfgRaw, _ := json.Marshal(map[string]any{
		"issuer": cp.URL, "connector_id": "conn_diag",
		"ldap": map[string]any{"url": "ldaps://" + ls.Addr(), "ca_file": ca, "bind_dn": ldaptest.ServiceDN,
			"bind_password_file": pw, "base_dn": ldaptest.BaseDN},
	})
	bridgeConfig := filepath.Join(stateDir, "bridge.json")
	_ = os.WriteFile(bridgeConfig, cfgRaw, 0o600)

	edgeHost, edgePort := tcpAcceptor(t)
	return &diagEnv{
		statePath: statePath, bridgeConfig: bridgeConfig, roots: roots, cpClient: cp.Client(),
		edgeHost: edgeHost, edgePort: edgePort,
		secrets: []string{plantTunnel, plantAgent, plantConsole, plantProxyUsr, plantProxyPw, creds.Token,
			keyFile.Current.PrivateKey, ldaptest.ServicePass, ldaptest.ServiceDN, ldaptest.BaseDN,
			ldaptest.AdaDN, "ada@corp.example", ldaptest.AdaPass, "Lovelace", ldaptest.StatePass},
	}
}

func (e *diagEnv) seams(endpoints []doctor.Endpoint) func(*diag.Options) {
	return func(o *diag.Options) {
		o.Doctor.SkipEgress = true
		o.Doctor.HTTPClient = e.cpClient
		o.RootCAs = e.roots
		o.Endpoints = endpoints
		o.PathAttempts = 2
	}
}

func runDiag(t *testing.T, seams func(*diag.Options), args ...string) (string, int) {
	t.Helper()
	orig := diagSeams
	diagSeams = seams
	t.Cleanup(func() { diagSeams = orig })
	var out bytes.Buffer
	err := cmdDiag(args, &out)
	return out.String(), exitCode(err)
}

// readArchive returns every file of the zip at path.
func readArchive(t *testing.T, path string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	files := map[string][]byte{}
	var order []string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		files[f.Name] = b
		order = append(order, f.Name)
	}
	// The manifest lists every other file with its size.
	var m struct {
		Files []struct {
			Name  string `json:"name"`
			Bytes int    `json:"bytes"`
		} `json:"files"`
	}
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if len(m.Files) != len(order)-1 || order[len(order)-1] != "manifest.json" {
		t.Fatalf("manifest lists %d files, archive has %v", len(m.Files), order)
	}
	for i, f := range m.Files {
		if f.Name != order[i] || f.Bytes != len(files[f.Name]) {
			t.Fatalf("manifest entry %+v does not match %s (%d bytes)", f, order[i], len(files[order[i]]))
		}
	}
	// Every file is well-formed.
	for name, b := range files {
		switch {
		case strings.HasSuffix(name, ".json"):
			if !json.Valid(b) {
				t.Errorf("%s is not valid JSON", name)
			}
		case strings.HasSuffix(name, ".jsonl"):
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				if !json.Valid(sc.Bytes()) {
					t.Errorf("%s has an invalid line %q", name, sc.Text())
				}
			}
		}
	}
	return files
}

// assertClean scans every file (and the terminal output) for the planted
// secrets and for the upstream project's name. The only exception for the
// name is debug/transport-output.log, the transport's own words, present
// only at the debug log level.
func assertClean(t *testing.T, files map[string][]byte, terminal string, secrets []string) {
	t.Helper()
	for name, b := range files {
		for _, s := range secrets {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s contains the planted value %q", name, s)
			}
		}
		if name != "debug/transport-output.log" {
			assertNeutral(t, "archive "+name, string(b))
		}
	}
	for _, s := range secrets {
		if strings.Contains(terminal, s) {
			t.Errorf("terminal output contains the planted value %q", s)
		}
	}
	assertNeutral(t, "diag terminal output", terminal)
}

func TestDiagEndToEnd(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://"+plantProxyUsr+":"+plantProxyPw+"@proxy.diag.example:3128")
	env := newDiagEnv(t)
	endpoints := []doctor.Endpoint{{Label: "edge-1", Host: env.edgeHost, Port: env.edgePort}}
	out := filepath.Join(t.TempDir(), "diag.zip")
	text, code := runDiag(t, env.seams(endpoints), "--state", env.statePath, "--bridge-config", env.bridgeConfig,
		"--output", out, "--duration", "2s", "--transport", filepath.Join(t.TempDir(), "no-transport"))
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	for _, want := range []string{"state                      ok", "agent                      ok", "reach:edge-1               ok",
		"reach:control_plane", "reach:issuer", "reach:directory", "ldap_bind                  ok", "path:edge-1", "live_capture",
		"result: ", "most likely cause: ", "archive: ", "manifest.json", "summary.txt"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if err := localfile.CheckOwnerOnly(out); err != nil {
		t.Fatalf("archive not owner-only: %v", err)
	}
	files := readArchive(t, out)
	for _, name := range []string{"summary.txt", "summary.json", "system.json", "time.json", "network.json",
		"reachability.verbose.json", "service.json", "agent/routes.json", "agent/health-report.json",
		"agent/live-capture.json", "status.json", "events.jsonl", "doctor.json", "environment.txt",
		"bridge-config.redacted.json", "version.txt"} {
		if _, ok := files[name]; !ok {
			t.Errorf("archive lacks %s", name)
		}
	}
	assertClean(t, files, text, env.secrets)
	// The proxy is named without its credentials.
	if !bytes.Contains(files["network.json"], []byte("http://proxy.diag.example:3128")) {
		t.Errorf("network.json lacks the proxy host: %s", files["network.json"])
	}
	// The live capture ran against the running agent.
	var cp diag.Capture
	if err := json.Unmarshal(files["agent/live-capture.json"], &cp); err != nil || len(cp.Samples) == 0 {
		t.Fatalf("live capture: %v %s", err, files["agent/live-capture.json"])
	}
	if !bytes.Contains(files["agent/routes.json"], []byte(`"route_name": "wiki"`)) {
		t.Errorf("routes: %s", files["agent/routes.json"])
	}

	// Refuses to overwrite without --force; --force overwrites.
	if text, code := runDiag(t, env.seams(endpoints), "--state", env.statePath, "--output", out, "--quick", "--duration", "1s"); code != 2 || !strings.Contains(text, "") {
		t.Fatalf("overwrite without --force: exit %d", code)
	}
	if _, code := runDiag(t, env.seams(endpoints), "--state", env.statePath, "--output", out, "--quick", "--force", "--duration", "1s"); code != 0 {
		t.Fatalf("--force: exit %d", code)
	}
}

func TestDiagJSONQuickAndNoDirectory(t *testing.T) {
	env := newDiagEnv(t)
	endpoints := []doctor.Endpoint{{Label: "edge-1", Host: env.edgeHost, Port: env.edgePort}}
	out := filepath.Join(t.TempDir(), "diag.zip")
	text, code := runDiag(t, env.seams(endpoints), "--state", env.statePath, "--bridge-config", env.bridgeConfig,
		"--output", out, "--json", "--quick", "--no-directory", "--duration", "1s")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	var s diag.Summary
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		t.Fatalf("--json output is not one summary object: %v\n%s", err, text)
	}
	if s.Archive == nil || s.Archive.Bytes == 0 || len(s.Archive.Files) == 0 || !s.Enrolled || !s.AgentRunning || s.Failed != 0 {
		t.Fatalf("summary = %+v", s)
	}
	names := map[string]string{}
	for _, st := range s.Steps {
		names[st.Name] = st.Status
	}
	if names["path"] != doctor.StatusSkipped || names["reach:directory"] != doctor.StatusSkipped {
		t.Fatalf("--quick / --no-directory not honoured: %v", names)
	}
	if _, ok := names["ldap_bind"]; ok {
		t.Fatal("--no-directory still bound to the directory")
	}
	// --no-directory skips only what contacts the directory: the bridge
	// config, the issuer and its keys, and the HPKE key are still checked.
	for _, n := range []string{"bridge_config", "proxy:jwks", "bridge_jwks", "bridge_hpke_key", "reach:issuer"} {
		if st, ok := names[n]; !ok || st == doctor.StatusSkipped || st == doctor.StatusFail {
			t.Errorf("--no-directory: %s = %q (present %v)", n, st, ok)
		}
	}
	for _, n := range []string{"ldap_tcp", "ldap_tls", "ldap_base_dn", "ldap_lockout_policy"} {
		if _, ok := names[n]; ok {
			t.Errorf("--no-directory ran %s", n)
		}
	}
	for n := range names {
		if strings.HasPrefix(n, "path:") {
			t.Fatalf("--quick ran %s", n)
		}
	}
	assertClean(t, readArchive(t, out), text, env.secrets)
}

// Without a state file, a bridge config or a network, every step fails or
// skips gracefully, an archive is still written, and the exit code says a
// check failed.
func TestDiagOfflineWithoutState(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	t.Setenv("VERIFYX_CONTROL_PLANE", "")
	t.Setenv("VERIFYX_BRIDGE_CONFIG", "")
	endpoints := []doctor.Endpoint{{Label: "edge-1", Host: "127.0.0.1", Port: port}, {Label: "edge-2", Host: "no-such-host.invalid", Port: "7844"}}
	seams := func(o *diag.Options) {
		o.Doctor.SkipEgress = true
		o.Endpoints = endpoints
		o.PathAttempts = 2
	}
	out := filepath.Join(t.TempDir(), "offline.zip")
	start := time.Now()
	text, code := runDiag(t, seams, "--state", filepath.Join(t.TempDir(), "missing", "state.json"), "--output", out)
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	if time.Since(start) > 45*time.Second {
		t.Fatalf("offline run took %s", time.Since(start))
	}
	for _, want := range []string{"state                      WARN", "not enrolled", "agent                      WARN",
		"reach:edge-1               FAIL", "reach:edge-2               FAIL", "reach:control_plane        SKIP",
		"live_capture               SKIP", "most likely cause: Connector network", "archive: "} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	files := readArchive(t, out)
	if _, ok := files["agent/live-capture.json"]; ok {
		t.Error("live capture without an agent")
	}
	assertClean(t, files, text, []string{plantTunnel})
}

func TestDiagUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"--duration", "2m"}, {"--duration", "0s"}, {"extra"}, {"--no-such-flag"}} {
		if _, code := runDiag(t, nil, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// A refused service account bind is a failed check (exit 1); neither the
// wrong password nor the bind DN reaches the archive.
func TestDiagRefusedBindLeaksNothing(t *testing.T) {
	env := newDiagEnv(t)
	const wrong = "PLANT-WRONG-BIND-PASSWORD-41aa"
	if err := localfile.WriteOwnerOnly(filepath.Join(filepath.Dir(env.statePath), "bind.pw"), []byte(wrong)); err != nil {
		t.Fatal(err)
	}
	endpoints := []doctor.Endpoint{{Label: "edge-1", Host: env.edgeHost, Port: env.edgePort}}
	out := filepath.Join(t.TempDir(), "diag.zip")
	text, code := runDiag(t, env.seams(endpoints), "--state", env.statePath, "--bridge-config", env.bridgeConfig,
		"--output", out, "--quick", "--duration", "1s")
	if code != 1 || !strings.Contains(text, "ldap_bind                  FAIL") {
		t.Fatalf("exit %d:\n%s", code, text)
	}
	assertClean(t, readArchive(t, out), text, append(env.secrets, wrong))
}
