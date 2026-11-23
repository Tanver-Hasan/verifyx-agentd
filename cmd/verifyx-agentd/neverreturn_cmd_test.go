package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

func TestConfigShowMarksDroppedSecretAttributes(t *testing.T) {
	path, _ := writeBridgeConfig(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["ldap"].(map[string]any)["allowed_attributes"] = []string{"mail", "cn", "UNICODEPWD", "msLAPS-Password"}
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdConfig([]string{"show", "--bridge-config", path, "--state", filepath.Join(t.TempDir(), "s.json")}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"ldap.allowed_attributes: mail, cn\n",
		"dropped attributes:      unicodePwd, msLAPS-Password (secret-bearing; listed in ldap.allowed_attributes but never returned: remove them)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// Without dropped names the line says so.
	path2, _ := writeBridgeConfig(t)
	out.Reset()
	if err := cmdConfig([]string{"show", "--bridge-config", path2, "--state", filepath.Join(t.TempDir(), "s.json")}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "dropped attributes:      none\n") {
		t.Fatalf("no dropped line:\n%s", out.String())
	}
}

func TestStatusTextShowsDroppedSecretAttributes(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	reg := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc", Now: func() time.Time { return now }})
	reg.EnableBridge(status.BridgeInfo{Listen: "127.0.0.1:7391", LDAPTLSMode: "ldaps", LDAPServerName: "dc1", SecretAttributesDropped: 2}, nil)
	snap := reg.Snapshot()
	var out bytes.Buffer
	writeStatusText(&out, &snap, now)
	want := "attributes    attention   2 secret-bearing attribute(s) dropped from ldap.allowed_attributes and never returned; see config show or doctor"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("missing %q in\n%s", want, out.String())
	}
	reg2 := status.New(status.Config{Version: "1.0.0", ConnectorID: "conn_abc", Now: func() time.Time { return now }})
	reg2.EnableBridge(status.BridgeInfo{Listen: "127.0.0.1:7391"}, nil)
	snap = reg2.Snapshot()
	out.Reset()
	writeStatusText(&out, &snap, now)
	if strings.Contains(out.String(), "secret-bearing") {
		t.Fatalf("line shown without dropped names:\n%s", out.String())
	}
}

// The README's "Never returned" list names every attribute on the table.
func TestReadmeListsEveryNeverReturnedAttribute(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "#### Never returned")
	if !ok {
		t.Fatal("README has no \"Never returned\" section")
	}
	if i := strings.Index(section, "\n#"); i >= 0 {
		section = section[:i]
	}
	for _, n := range bridge.NeverReturnedAttributes() {
		if !strings.Contains(section, "`"+n+"`") {
			t.Errorf("README never-returned section misses %s", n)
		}
	}
}
