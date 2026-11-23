package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
)

// "directory verify" explains a hardened account's logon_not_permitted to
// the operator; the JSON (the wire form) does not carry the cause.
func TestDirectoryVerifyExplainsHardenedAccounts(t *testing.T) {
	cfg, _ := directoryFixture(t)
	for login, want := range map[string]string{
		"protected": "cause:     the directory refused the account (AD data 52f)",
		"smartcard": "cause:     the account requires a smart card",
	} {
		withPasswordInput(t, false, nil, ldaptest.StatePass+"\n")
		var out bytes.Buffer
		err := cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", login, "--password-file", "-"}, &out)
		if exitCode(err) != 1 {
			t.Fatalf("%s: exit = %d (%v)", login, exitCode(err), err)
		}
		for _, w := range []string{"result:    logon_not_permitted", "password verified: no", want} {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: missing %q in:\n%s", login, w, out.String())
			}
		}
		withPasswordInput(t, false, nil, ldaptest.StatePass+"\n")
		out.Reset()
		_ = cmdDirectory([]string{"verify", "--bridge-config", cfg, "--login", login, "--password-file", "-", "--json"}, &out)
		if !strings.Contains(out.String(), `"result":"logon_not_permitted"`) || strings.Contains(out.String(), "cause") ||
			strings.Contains(out.String(), "smartcard") || strings.Contains(out.String(), "restriction") {
			t.Fatalf("%s json: %s", login, out.String())
		}
	}
	// Every cause has an explanation; no other result prints one.
	for _, c := range []string{bridge.CauseAccountRestriction, bridge.CauseSmartcardRequired, bridge.CauseTooManySIDs, bridge.CauseLogonTypeNotGranted} {
		if causeExplanations[c] == "" {
			t.Errorf("no explanation for %s", c)
		}
	}
	var out bytes.Buffer
	writeVerifyResult(&out, &bridge.VerifyResult{Result: bridge.ResultLogonNotPermitted, DirectoryKind: bridge.KindActiveDirectory})
	if strings.Contains(out.String(), "cause:") {
		t.Fatalf("cause line without a cause:\n%s", out.String())
	}
}
