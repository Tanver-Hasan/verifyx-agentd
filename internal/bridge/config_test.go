package bridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// baseConfig returns a valid configuration document as a map so tests can
// change one field at a time.
func baseConfig(t *testing.T) map[string]any {
	t.Helper()
	dir := t.TempDir()
	pw := writeFile(t, dir, "bind.pw", "hunter2\n")
	return map[string]any{
		"issuer":       "https://acme.verifyx.tanver.xyz",
		"connector_id": "conn_abc",
		"ldap": map[string]any{
			"url":                "ldaps://dc1.corp.example:636",
			"bind_dn":            "CN=svc-verifyx,OU=Service,DC=corp,DC=example",
			"bind_password_file": pw,
			"base_dn":            "DC=corp,DC=example",
		},
	}
}

func parse(t *testing.T, m map[string]any) (*Config, error) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return ParseConfig(b)
}

func ldapSection(m map[string]any) map[string]any {
	l, _ := m["ldap"].(map[string]any)
	return l
}

func TestConfigDefaults(t *testing.T) {
	cfg, err := parse(t, baseConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != DefaultListen || cfg.MaxPageSize != DefaultMaxPageSize {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if time.Duration(cfg.Timeouts.Operation) != DefaultOperationTimeout {
		t.Fatalf("operation timeout = %v", cfg.Timeouts.Operation)
	}
	if cfg.LDAP.TLSMode() != "ldaps" || cfg.LDAP.EffectiveServerName() != "dc1.corp.example" {
		t.Fatalf("tls mode/server name = %s/%s", cfg.LDAP.TLSMode(), cfg.LDAP.EffectiveServerName())
	}
	if cfg.LDAP.bindPassword != "hunter2" {
		t.Fatal("password file trailing newline not trimmed")
	}
	if len(cfg.LDAP.AllowedAttributes) != len(DefaultAllowedAttributes) {
		t.Fatal("default allow-list not applied")
	}
}

func TestConfigEnvPasswordIsRemovedFromEnvironment(t *testing.T) {
	m := baseConfig(t)
	l := ldapSection(m)
	delete(l, "bind_password_file")
	l["bind_password_env"] = "VERIFYX_TEST_BIND_PW_UNSET"
	t.Setenv("VERIFYX_TEST_BIND_PW_UNSET", "s3cret")
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAP.bindPassword != "s3cret" {
		t.Fatal("password not loaded")
	}
	if _, ok := os.LookupEnv("VERIFYX_TEST_BIND_PW_UNSET"); ok {
		t.Fatal("bind password is still in the process environment after load")
	}
	for _, kv := range os.Environ() {
		if strings.Contains(kv, "s3cret") {
			t.Fatal("bind password is still in os.Environ()")
		}
	}
}

func TestConfigStartTLSAndEnvPassword(t *testing.T) {
	m := baseConfig(t)
	l := ldapSection(m)
	l["url"] = "ldap://dc1.corp.example"
	l["start_tls"] = true
	l["server_name"] = "dc1.corp.internal"
	delete(l, "bind_password_file")
	l["bind_password_env"] = "VERIFYX_TEST_BIND_PW"
	t.Setenv("VERIFYX_TEST_BIND_PW", "pw")
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LDAP.TLSMode() != "starttls" || cfg.LDAP.address != "dc1.corp.example:389" || cfg.LDAP.EffectiveServerName() != "dc1.corp.internal" {
		t.Fatalf("unexpected: %s %s %s", cfg.LDAP.TLSMode(), cfg.LDAP.address, cfg.LDAP.EffectiveServerName())
	}
}

func TestConfigRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, m map[string]any)
		want   string
	}{
		{"cleartext ldap", func(_ *testing.T, m map[string]any) { ldapSection(m)["url"] = "ldap://dc1:389" }, "cleartext"},
		{"ldaps with start_tls", func(_ *testing.T, m map[string]any) { ldapSection(m)["start_tls"] = true }, "start_tls"},
		{"unknown scheme", func(_ *testing.T, m map[string]any) { ldapSection(m)["url"] = "ldapi:///var/run/ldap" }, "ldap.url"},
		{"empty bind password file", func(t *testing.T, m map[string]any) {
			ldapSection(m)["bind_password_file"] = writeFile(t, t.TempDir(), "empty", "\n")
		}, "password is empty"},
		{"empty bind password env", func(t *testing.T, m map[string]any) {
			l := ldapSection(m)
			delete(l, "bind_password_file")
			l["bind_password_env"] = "VERIFYX_TEST_EMPTY_PW"
			t.Setenv("VERIFYX_TEST_EMPTY_PW", "")
		}, "password is empty"},
		{"inline password field", func(_ *testing.T, m map[string]any) { ldapSection(m)["bind_password"] = "x" }, "unknown field"},
		{"both password sources", func(_ *testing.T, m map[string]any) { ldapSection(m)["bind_password_env"] = "X" }, "exactly one"},
		{"non-loopback listen", func(_ *testing.T, m map[string]any) { m["listen"] = "0.0.0.0:7391" }, "loopback"},
		{"all-interfaces listen", func(_ *testing.T, m map[string]any) { m["listen"] = ":7391" }, "loopback"},
		{"lan listen", func(_ *testing.T, m map[string]any) { m["listen"] = "10.0.0.5:7391" }, "loopback"},
		{"http issuer", func(_ *testing.T, m map[string]any) { m["issuer"] = "http://acme.verifyx.tanver.xyz" }, "https"},
		{"missing issuer", func(_ *testing.T, m map[string]any) { delete(m, "issuer") }, "issuer"},
		{"unknown top-level field", func(_ *testing.T, m map[string]any) { m["insecure_skip_verify"] = true }, "unknown field"},
		{"unknown ldap field", func(_ *testing.T, m map[string]any) { ldapSection(m)["insecure_skip_verify"] = true }, "unknown field"},
		{"page size over hard cap", func(_ *testing.T, m map[string]any) { m["max_page_size"] = 1001 }, "max_page_size"},
		{"bad connector id", func(_ *testing.T, m map[string]any) { m["connector_id"] = "a/b" }, "connector_id"},
		{"bad base dn", func(_ *testing.T, m map[string]any) { ldapSection(m)["base_dn"] = "not a dn" }, "base_dn"},
		{"bad allowed attribute", func(_ *testing.T, m map[string]any) { ldapSection(m)["allowed_attributes"] = []string{"mail;binary"} }, "allowed_attributes"},
		{"ca file without certs", func(t *testing.T, m map[string]any) {
			ldapSection(m)["ca_file"] = writeFile(t, t.TempDir(), "ca.pem", "not pem")
		}, "ca_file"},
		{"bad timeout", func(_ *testing.T, m map[string]any) { m["timeouts"] = map[string]any{"dial": "forever"} }, "duration"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := baseConfig(t)
			tc.mutate(t, m)
			_, err := parse(t, m)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadConfigFromFileAndTrailingData(t *testing.T) {
	m := baseConfig(t)
	b, _ := json.Marshal(m)
	dir := t.TempDir()
	if _, err := LoadConfig(writeFile(t, dir, "bridge.json", string(b))); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, err := LoadConfig(writeFile(t, dir, "two.json", string(b)+string(b))); err == nil {
		t.Fatal("trailing JSON accepted")
	}
	if _, err := LoadConfig(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestConfigAcceptsLoopbackVariants(t *testing.T) {
	for _, l := range []string{"127.0.0.1:7391", "[::1]:7391", "localhost:7391", "127.0.0.2:80"} {
		m := baseConfig(t)
		m["listen"] = l
		if _, err := parse(t, m); err != nil {
			t.Fatalf("%s rejected: %v", l, err)
		}
	}
}
