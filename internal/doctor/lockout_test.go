package doctor

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
)

func lockoutFixture(t *testing.T) (*ldaptest.Server, *bridge.Config) {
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
	ca, pw := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "pw")
	_ = os.WriteFile(ca, ls.CAPEM, 0o600)
	_ = os.WriteFile(pw, []byte(ldaptest.ServicePass), 0o600)
	doc, _ := json.Marshal(map[string]any{"issuer": "https://i.example", "connector_id": "c",
		"ldap": map[string]any{"url": "ldaps://" + ls.Addr(), "ca_file": ca, "bind_dn": ldaptest.ServiceDN,
			"bind_password_file": pw, "base_dn": ldaptest.BaseDN}})
	cfg, err := bridge.ParseConfig(doc)
	if err != nil {
		t.Fatal(err)
	}
	return ls, cfg
}

func TestLockoutPolicyCheck(t *testing.T) {
	ls, cfg := lockoutFixture(t)
	dc := cfg.DirectoryConfig(slog.New(slog.DiscardHandler))
	check := func() Report { return finish(lockoutPolicyCheck(context.Background(), cfg, dc)) }

	if r := check(); r.Status != StatusOK || !strings.Contains(r.Detail, "no lockout threshold") {
		t.Fatalf("threshold 0: %+v", r)
	}
	ls.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "5")
	r := check()
	if r.Status != StatusWarn || !strings.Contains(r.Detail, "after 5 wrong passwords for 10m0s") ||
		!strings.Contains(r.Detail, "bridge max_failures 3, cool-down 10m0s (reduced from the configured 5)") || !strings.Contains(r.Hint, "to 3 or less") {
		t.Fatalf("threshold 5: %+v", r)
	}
	ls.SetAttr(ldaptest.BaseDN, "lockoutThreshold", "20")
	if r := check(); r.Status != StatusOK || !strings.Contains(r.Detail, "max_failures 5") {
		t.Fatalf("threshold 20: %+v", r)
	}
	ls.Hidden = []string{ldaptest.BaseDN}
	if r := check(); r.Status != StatusWarn || !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("unreadable: %+v", r)
	}
	ls.Hidden = nil
	ls.AD = false
	if r := check(); r.Status != StatusOK || !strings.Contains(r.Detail, "not Active Directory") {
		t.Fatalf("not AD: %+v", r)
	}
}
