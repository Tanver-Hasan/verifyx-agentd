package bridge

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

// Hardened Active Directory accounts: Protected Users (bind sub-code 52f)
// and smart-card-only accounts (userAccountControl SMARTCARD_REQUIRED) are
// logon_not_permitted, never a wrong password, and never count toward the
// failure budget.

func countReason(logs, reason string) int {
	return strings.Count(logs, `"reason":"`+reason+`"`)
}

func TestProtectedUsers52fIsNotAWrongPassword(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 2} }})
	// Far past max_failures, with right and wrong passwords: never
	// throttled, never verified.
	for i, pw := range []string{"wrong", "wrong", "wrong", ldaptest.StatePass, "wrong", ldaptest.StatePass} {
		r := h.ok(testclient.Input{Login: "protected", Password: pw})
		wantVerified(t, "protected attempt "+string(rune('0'+i)), r, ResultLogonNotPermitted, false)
	}
	if n := countReason(h.logs.String(), CauseAccountRestriction); n != 6 {
		t.Fatalf("%d events with reason %s:\n%s", n, CauseAccountRestriction, h.logs.String())
	}
	// The status counter sees the existing result code.
	for _, got := range h.rep.results {
		if got != ResultLogonNotPermitted {
			t.Fatalf("reported %v", h.rep.results)
		}
	}
	// The throttle itself works at this budget: two wrong passwords for
	// Ada pause her.
	h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	h.ok(testclient.Input{Login: "ada", Password: "wrong"})
	wantVerified(t, "ada after two failures", h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass}), ResultThrottled, false)
	// The cause is available to the local tools, not on the wire.
	res, err := h.srv.VerifyCredentials(context.Background(), VerifyRequest{Login: "protected", Password: []byte("wrong")})
	if err != nil || res.Result != ResultLogonNotPermitted || res.Cause != CauseAccountRestriction {
		t.Fatalf("%v %+v", err, res)
	}
	b, err := VerifyResponseJSON(res)
	if err != nil || strings.Contains(string(b), CauseAccountRestriction) || strings.Contains(string(b), "cause") {
		t.Fatalf("cause on the wire: %s %v", b, err)
	}
}

func TestOtherUnmeasuredSubCodesAreNotWrongPasswords(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 1} }})
	for login, cause := range map[string]string{"toomanysids": CauseTooManySIDs, "nologonright": CauseLogonTypeNotGranted} {
		for range 3 {
			res, err := h.srv.VerifyCredentials(context.Background(), VerifyRequest{Login: login, Password: []byte(ldaptest.StatePass)})
			if err != nil || res.Result != ResultLogonNotPermitted || res.PasswordVerified || res.Cause != cause {
				t.Fatalf("%s: %v %+v", login, err, res)
			}
		}
	}
}

func TestSmartcardRequiredNeverBindsAsTheUser(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 1} }})
	equaliser := equaliserRDN + "," + ldaptest.BaseDN
	for i, pw := range []string{ldaptest.StatePass, "wrong", "wrong", ldaptest.StatePass} {
		h.ldap.ResetOps()
		r := h.ok(testclient.Input{Login: "smartcard", Password: pw})
		wantVerified(t, "smartcard attempt "+string(rune('0'+i)), r, ResultLogonNotPermitted, false)
		if n := bindsAs(h, ldaptest.SmartcardDN); n != 0 {
			t.Fatalf("bound as the smart-card user %d time(s)", n)
		}
		// Timing: the same connect and bind round trip as a real bind,
		// against a DN that does not exist, so no account's counter moves.
		if n := bindsAs(h, equaliser); n != 1 {
			t.Fatalf("equalising binds = %d, want 1", n)
		}
	}
	if n := countReason(h.logs.String(), CauseSmartcardRequired); n != 4 {
		t.Fatalf("%d events with reason %s:\n%s", n, CauseSmartcardRequired, h.logs.String())
	}
	res, err := h.srv.VerifyCredentials(context.Background(), VerifyRequest{Login: "smartcard", Password: []byte("wrong")})
	if err != nil || res.Cause != CauseSmartcardRequired || !res.UserFound {
		t.Fatalf("%v %+v", err, res)
	}
	// The failure budget was never touched: a budget of 1 would have paused
	// after one counted failure.
	if h.srv.PausedUsers() != 0 {
		t.Fatalf("paused users = %d", h.srv.PausedUsers())
	}
}

// When userAccountControl cannot be read (absent: the service account may
// not read it) or is malformed, the check runs exactly as before: bind,
// and the bind decides.
func TestSmartcardFlagUnreadableOrMalformedBindsAsBefore(t *testing.T) {
	for _, uac := range [][]string{nil, {"not-a-number"}, {"262656", "512"}, {"512"}, {"4294967296"}} {
		h := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) { m["auth"] = map[string]any{"max_failures": 50} }})
		h.ldap.SetAttr(ldaptest.SmartcardDN, "userAccountControl", uac...)
		wantVerified(t, "right password", h.ok(testclient.Input{Login: "smartcard", Password: ldaptest.StatePass, Groups: "none"}), ResultOK, true)
		wantVerified(t, "wrong password", h.ok(testclient.Input{Login: "smartcard", Password: "wrong"}), ResultInvalidCredentials, false)
		if bindsAs(h, ldaptest.SmartcardDN) != 2 {
			t.Fatalf("uac %v: binds = %d, want 2", uac, bindsAs(h, ldaptest.SmartcardDN))
		}
	}
}

func TestSmartcardRequiredValueParsing(t *testing.T) {
	entry := func(vals ...string) *ldapconn.Entry {
		e := &ldapconn.Entry{}
		if vals != nil {
			a := ldapconn.Attribute{Name: "UserAccountControl"}
			for _, v := range vals {
				a.Values = append(a.Values, []byte(v))
			}
			e.Attributes = append(e.Attributes, a)
		}
		return e
	}
	cases := []struct {
		vals []string
		want bool
	}{
		{nil, false},
		{[]string{"512"}, false},
		{[]string{"262656"}, true},      // NORMAL_ACCOUNT | SMARTCARD_REQUIRED
		{[]string{"262144"}, true},      // SMARTCARD_REQUIRED alone
		{[]string{"-2147221504"}, true}, // 0x80040000 as AD's signed 32-bit value
		{[]string{"66048"}, false},      // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD
		{[]string{""}, false},
		{[]string{"0x40000"}, false},
		{[]string{"262656", "262656"}, false},
		{[]string{"9999999999"}, false},
	}
	for _, c := range cases {
		if got := smartcardRequired(entry(c.vals...)); got != c.want {
			t.Errorf("%v = %v, want %v", c.vals, got, c.want)
		}
	}
}

// A directory not identified as Active Directory gets none of this: the
// same LDAP result 49 is a wrong password, and userAccountControl is not
// read.
func TestHardenedAccountRulesOnlyOnAD(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{nonAD: true, mutate: func(m map[string]any) {
		m["user_filter"] = "(objectClass=user)"
		m["auth"] = map[string]any{"max_failures": 50}
	}})
	wantVerified(t, "52f off AD", h.ok(testclient.Input{Login: "protected", Password: ldaptest.StatePass}), ResultInvalidCredentials, false)
	wantVerified(t, "smartcard off AD", h.ok(testclient.Input{Login: "smartcard", Password: ldaptest.StatePass, Groups: "none"}), ResultOK, true)
	if bindsAs(h, ldaptest.SmartcardDN) != 1 {
		t.Fatal("the smart-card user was not bound off AD")
	}
	if strings.Contains(h.logs.String(), `"reason"`) {
		t.Fatalf("reason logged off AD: %s", h.logs.String())
	}
}

// The internal userAccountControl read never reaches the response unless
// the caller asked for it and it is allowed; it works without being on
// the allow-list.
func TestUserAccountControlInternalReadNotLeaked(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	h.ldap.SetAttr(ldaptest.AdaDN, "userAccountControl", "512")
	r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none"})
	if r.Result != ResultOK {
		t.Fatalf("%+v", r)
	}
	if _, ok := r.User.Attributes["userAccountControl"]; ok {
		t.Fatalf("returned without a request: %+v", r.User.Attributes)
	}
	// Asked for and on the (default) allow-list: returned, as before.
	r = h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Groups: "none", Attributes: []string{"userAccountControl"}})
	if v := r.User.Attributes["userAccountControl"]; len(v.Values) != 1 || v.Values[0] != "512" {
		t.Fatalf("requested: %+v", r.User.Attributes)
	}

	// Not on the allow-list: the smart-card check still works, and asking
	// for the attribute is refused like any name off the list.
	h2 := newVerifyHarness(t, vhOptions{mutate: func(m map[string]any) {
		m["ldap"].(map[string]any)["allowed_attributes"] = []string{"sAMAccountName", "userPrincipalName", "mail", "cn", "objectClass", "objectCategory"}
	}})
	wantVerified(t, "smartcard, uac not allowed", h2.ok(testclient.Input{Login: "smartcard", Password: ldaptest.StatePass}), ResultLogonNotPermitted, false)
	if status, r := h2.call(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Attributes: []string{"userAccountControl"}}); status != http.StatusBadRequest || r.Error != "invalid_request" {
		t.Fatalf("not allowed: %d %+v", status, r)
	}
}
