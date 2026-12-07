package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
)

// directoryFixture starts a fake LDAPS directory and writes a bridge config
// for it.
func directoryFixture(t *testing.T) (string, *ldaptest.Server) {
	t.Helper()
	ls, err := ldaptest.New()
	if err != nil {
		t.Fatal(err)
	}
	ls.ADFixture(0)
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
		"hpke": map[string]any{"previous_key_grace": "2h"},
	})
	cfg := filepath.Join(dir, "bridge.json")
	_ = os.WriteFile(cfg, raw, 0o600)
	return cfg, ls
}

func withPasswordInput(t *testing.T, terminal bool, prompt func(string) ([]byte, error), stdin string) {
	t.Helper()
	oldT, oldP, oldS := stdinIsTerminalFn, promptPasswordFn, stdinReader
	stdinIsTerminalFn = func() bool { return terminal }
	if prompt != nil {
		promptPasswordFn = prompt
	}
	stdinReader = strings.NewReader(stdin)
	t.Cleanup(func() { stdinIsTerminalFn, promptPasswordFn, stdinReader = oldT, oldP, oldS })
}

func exitCode(err error) int {
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	if err != nil {
		return 1
	}
	return 0
}

func TestDirectoryVerifyPromptsOnTerminal(t *testing.T) {
	cfg, ls := directoryFixture(t)
	prompted := ""
	withPasswordInput(t, true, func(p string) ([]byte, error) {
		prompted = p
		return []byte(ldaptest.AdaPass), nil
	}, "")
	var out bytes.Buffer
	err := cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", "ada@corp.example", "--groups", "nested"}, &out)
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, out.String())
	}
	if prompted == "" {
		t.Fatal("no prompt")
	}
	for _, want := range []string{"result:    ok", "password verified: yes", "directory: active_directory", "dn:        " + ldaptest.AdaDN, "All Staff", "mail: ada@corp.example",
		"via in_chain", "Domain Users (" + ldaptest.DomUsersDN + ") [primary]", "(" + ldaptest.OutsideDN + ") [no guid]"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	binds := 0
	for _, op := range ls.Ops() {
		if op.Kind == "bind" && strings.EqualFold(op.BindDN, ldaptest.AdaDN) {
			binds++
		}
	}
	if binds != 1 {
		t.Fatalf("user binds = %d", binds)
	}
}

func TestDirectoryVerifyPasswordFromStdinAndFailure(t *testing.T) {
	cfg, _ := directoryFixture(t)
	withPasswordInput(t, false, func(string) ([]byte, error) {
		t.Fatal("prompted although --password-file was given")
		return nil, nil
	}, "wrong-password\n")
	var out bytes.Buffer
	err := cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", "ada", "--password-file", "-", "--json"}, &out)
	if exitCode(err) != 1 {
		t.Fatalf("exit = %d (%v)", exitCode(err), err)
	}
	if !strings.Contains(out.String(), `"password_verified":false`) {
		t.Fatalf("json lacks password_verified: %s", out.String())
	}
	if !strings.Contains(out.String(), `"result":"invalid_credentials"`) {
		t.Fatalf("out = %s", out.String())
	}
	withPasswordInput(t, false, nil, ldaptest.AdaPass+"\r\n")
	out.Reset()
	if err := cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", "ada", "--password-file", "-", "--groups", "none"}, &out); err != nil {
		t.Fatalf("stdin password: %v %s", err, out.String())
	}
}

func TestDirectoryVerifyRequiresPasswordFileWithoutTerminal(t *testing.T) {
	cfg, ls := directoryFixture(t)
	withPasswordInput(t, false, func(string) ([]byte, error) {
		t.Fatal("prompted without a terminal")
		return nil, nil
	}, ldaptest.AdaPass+"\n")
	err := cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", "ada"}, &bytes.Buffer{})
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "--password-file -") {
		t.Fatalf("err = %v", err)
	}
	withPasswordInput(t, false, nil, "\n")
	err = cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", "ada", "--password-file", "-"}, &bytes.Buffer{})
	if exitCode(err) != 2 {
		t.Fatalf("empty password: %v", err)
	}
	if len(ls.Ops()) != 0 {
		t.Fatalf("directory contacted: %+v", ls.Ops())
	}
}

func TestBridgeKeyShowAndRotate(t *testing.T) {
	cfg, _ := directoryFixture(t)
	state := filepath.Join(t.TempDir(), "state.json")
	var out bytes.Buffer
	if err := cmdBridge([]string{"key", "show", "--state", state}, &out); err == nil || !strings.Contains(err.Error(), "no bridge key yet") {
		t.Fatalf("show without key: %v", err)
	}
	out.Reset()
	if err := cmdBridge([]string{"key", "rotate", "--state", state, "--bridge-config", cfg}, &out); err != nil {
		t.Fatal(err)
	}
	first := out.String()
	if !strings.Contains(first, "current key:") || strings.Contains(first, "previous key:") || !strings.Contains(first, "ChaCha20-Poly1305") {
		t.Fatalf("rotate output:\n%s", first)
	}
	out.Reset()
	if err := cmdBridge([]string{"key", "rotate", "--state", state, "--bridge-config", cfg}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "previous key:") || !strings.Contains(out.String(), "valid until:") {
		t.Fatalf("second rotate output:\n%s", out.String())
	}
	out.Reset()
	if err := cmdBridge([]string{"key", "show", "--state", state, "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []struct {
			KID       string `json:"kid"`
			KEM       int    `json:"kem"`
			PublicKey string `json:"public_key"`
			NotAfter  *int64 `json:"not_after"`
		} `json:"bridge_keys"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Keys) != 2 || doc.Keys[0].KEM != 32 || doc.Keys[1].NotAfter == nil {
		t.Fatalf("json = %s (%v)", out.String(), err)
	}
	// show prints only public material.
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(state), credkey.FileName))
	var file struct {
		Current struct {
			PrivateKey string `json:"private_key"`
		} `json:"current"`
	}
	_ = json.Unmarshal(raw, &file)
	if file.Current.PrivateKey == "" || strings.Contains(out.String(), file.Current.PrivateKey) {
		t.Fatal("show printed the private key")
	}
	// The response-signing key rotated with it: two published keys, the
	// previous one with not_after, and its private key never printed.
	var rdoc struct {
		Keys []struct {
			KID      string `json:"kid"`
			Alg      string `json:"alg"`
			Crv      string `json:"crv"`
			X        string `json:"x"`
			Y        string `json:"y"`
			NotAfter *int64 `json:"not_after"`
		} `json:"bridge_response_keys"`
	}
	if err := json.Unmarshal(out.Bytes(), &rdoc); err != nil || len(rdoc.Keys) != 2 || rdoc.Keys[0].Alg != "ES256" || rdoc.Keys[0].Crv != "P-256" ||
		rdoc.Keys[0].X == "" || rdoc.Keys[0].NotAfter != nil || rdoc.Keys[1].NotAfter == nil || rdoc.Keys[0].KID == rdoc.Keys[1].KID {
		t.Fatalf("response keys json = %s (%v)", out.String(), err)
	}
	raw, _ = os.ReadFile(filepath.Join(filepath.Dir(state), respkey.FileName))
	file.Current.PrivateKey = ""
	_ = json.Unmarshal(raw, &file)
	if file.Current.PrivateKey == "" || strings.Contains(out.String(), file.Current.PrivateKey) {
		t.Fatal("show printed the response key's private key")
	}
	out.Reset()
	if err := cmdBridge([]string{"key", "show", "--state", state}, &out); err != nil || !strings.Contains(out.String(), "response-signing key, current:") ||
		!strings.Contains(out.String(), rdoc.Keys[0].KID) || !strings.Contains(out.String(), "response-signing key, previous") {
		t.Fatalf("show text = %s (%v)", out.String(), err)
	}
}

// "bridge key show" on a state directory from before response signing
// (an HPKE key but no response key) says so instead of failing.
func TestBridgeKeyShowWithoutResponseKey(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	if _, err := credkey.LoadOrCreate(filepath.Join(filepath.Dir(state), credkey.FileName), credkey.Options{}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdBridge([]string{"key", "show", "--state", state}, &out); err != nil || !strings.Contains(out.String(), "response-signing key: none yet") {
		t.Fatalf("show = %s (%v)", out.String(), err)
	}
	out.Reset()
	if err := cmdBridge([]string{"key", "show", "--state", state, "--json"}, &out); err != nil || strings.Contains(out.String(), "bridge_response_keys") {
		t.Fatalf("show --json = %s (%v)", out.String(), err)
	}
}
