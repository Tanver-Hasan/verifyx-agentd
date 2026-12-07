package bridge

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/accountref"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

const adaGUID = "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1" // ldaptest.GUID(0xa1)

func refOf(t *testing.T, r verifyResp) string {
	t.Helper()
	if r.AccountRef == nil || *r.AccountRef == "" {
		t.Fatalf("no account_ref: %+v", r)
	}
	return *r.AccountRef
}

func noRef(t *testing.T, what string, r verifyResp) {
	t.Helper()
	if r.AccountRef != nil {
		t.Fatalf("%s: account_ref %q present: %+v", what, *r.AccountRef, r)
	}
}

func lenient(m map[string]any) { m["auth"] = map[string]any{"max_failures": 50} }

// The UPN, sAMAccountName and mail of one account give one reference (the
// HMAC of its objectGUID); another account gives another; ok carries none.
// The reference is never logged.
func TestVerifyAccountRefOneAccountThreeSpellings(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: lenient})
	h.ldap.SetAttr(ldaptest.AdaDN, "mail", "ada.lovelace@corp.example")
	want := h.refs.Ref(adaGUID)
	for _, in := range []testclient.Input{
		{Login: "ada@corp.example", LoginAttributes: []string{"userPrincipalName"}},
		{Login: "ada", LoginAttributes: []string{"sAMAccountName"}},
		{Login: "ada.lovelace@corp.example", LoginAttributes: []string{"mail"}},
		{Login: "  ADA  "},
	} {
		in.Password = "wrong"
		r := h.ok(in)
		if r.Result != ResultInvalidCredentials {
			t.Fatalf("%q: %+v", in.Login, r)
		}
		if got := refOf(t, r); got != want {
			t.Fatalf("%q: account_ref %q, want %q", in.Login, got, want)
		}
	}
	other := h.ok(testclient.Input{Login: "many", Password: "wrong"})
	if other.Result != ResultInvalidCredentials || refOf(t, other) == want {
		t.Fatalf("two accounts, one reference: %+v", other)
	}
	noRef(t, "ok", h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"}))
	if strings.Contains(h.logs.String(), want) {
		t.Fatal("account_ref logged")
	}
}

// Every account-state refusal of a found account carries the reference;
// not_found (also AD sub-code 525 after the lookup) and ambiguous never do.
func TestVerifyAccountRefOnFailureResultsOnly(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: lenient})
	for i, st := range ldaptest.StateUsers {
		r := h.ok(testclient.Input{Login: st.Login, Password: ldaptest.StatePass})
		if st.Sub == "525" {
			if r.Result != ResultNotFound {
				t.Fatalf("%s: %+v", st.Login, r)
			}
			noRef(t, "525", r)
			continue
		}
		guid, _ := ldapconnGUID(byte(0xc0 + i))
		if !accountRefResults[r.Result] || refOf(t, r) != h.refs.Ref(guid) {
			t.Fatalf("%s: %+v", st.Login, r)
		}
	}
	noRef(t, "not_found", h.ok(testclient.Input{Login: "nobody@corp.example", Password: "whatever"}))
	amb := h.ok(testclient.Input{Login: "dup@corp.example", Password: ldaptest.StatePass})
	if amb.Result != ResultAmbiguous {
		t.Fatalf("%+v", amb)
	}
	noRef(t, "ambiguous", amb)
}

// The throttle answers after the lookup, so a throttled reply carries the
// account's reference too.
func TestVerifyAccountRefWhenThrottled(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) {
		m["auth"] = map[string]any{"max_failures": 1, "failure_window": "10m", "cooldown": "5m"}
	}})
	if r := h.ok(testclient.Input{Login: "ada", Password: "wrong"}); r.Result != ResultInvalidCredentials {
		t.Fatalf("%+v", r)
	}
	r := h.ok(testclient.Input{Login: "ada@corp.example", Password: ldaptest.AdaPass})
	if r.Result != ResultThrottled || refOf(t, r) != h.refs.Ref(adaGUID) {
		t.Fatalf("%+v", r)
	}
}

// A restart that reloads the key file gives the same reference; an agent
// with another key gives another one; without a key there is none.
func TestVerifyAccountRefStableAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), accountref.FileName)
	first := refOf(t, newVerifyHarness(t, vhOptions{refsPath: path}).ok(testclient.Input{Login: "ada", Password: "wrong"}))
	again := refOf(t, newVerifyHarness(t, vhOptions{refsPath: path}).ok(testclient.Input{Login: "ada", Password: "wrong"}))
	if first != again {
		t.Fatalf("reference changed across a restart: %q %q", first, again)
	}
	if other := refOf(t, newVerifyHarness(t, vhOptions{}).ok(testclient.Input{Login: "ada", Password: "wrong"})); other == first {
		t.Fatal("two keys gave one reference")
	}
	noRef(t, "no key", newVerifyHarness(t, vhOptions{noRefs: true}).ok(testclient.Input{Login: "ada", Password: "wrong"}))
}

// On a directory that is not Active Directory the id is entryUUID
// (lower-cased); objectGUID is not used there, so an entry without
// entryUUID has no reference.
func TestVerifyAccountRefEntryUUID(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) {
		m["user_filter"] = "(objectClass=user)"
		lenient(m)
	}})
	noRef(t, "no entryUUID", h.ok(testclient.Input{Login: "ada", Password: "wrong"}))
	h.ldap.SetAttr(ldaptest.AdaDN, "entryUUID", "0E1F2A3B-4C5D-6E7F-8091-A2B3C4D5E6F7")
	r := h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	if r.Result != ResultInvalidCredentials || refOf(t, r) != h.refs.Ref("0e1f2a3b-4c5d-6e7f-8091-a2b3c4d5e6f7") {
		t.Fatalf("%+v", r)
	}
	h.ldap.SetAttr(ldaptest.AdaDN, "entryUUID", "not-a-uuid")
	noRef(t, "malformed entryUUID", h.ok(testclient.Input{Login: "ada", Password: "wrong"}))
}

// VerifyResponseJSON emits account_ref only on the listed results, even if
// a result carried one by mistake.
func TestVerifyResponseJSONAccountRefOnlyOnFailures(t *testing.T) {
	for _, res := range VerifyResults {
		b, err := VerifyResponseJSON(&VerifyResult{Result: res, AccountRef: "REF"})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(b), `"account_ref":"REF"`); got != accountRefResults[res] {
			t.Fatalf("%s: account_ref present %v: %s", res, got, b)
		}
	}
	for _, res := range []string{ResultOK, ResultNotFound, ResultAmbiguous, ResultDirectoryDown} {
		if accountRefResults[res] {
			t.Fatalf("%s must never carry account_ref", res)
		}
	}
}

func ldapconnGUID(n byte) (string, error) { return ldapconn.GUIDToUUID(ldaptest.GUID(n)) }
