package bridge

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

// wantNeverReturned is the list as specified, group by group. The table in
// neverreturn.go must hold exactly these names.
var wantNeverReturned = []string{
	"unicodePwd", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "supplementalCredentials", "userPassword", "unixUserPassword", "msSFU30Password",
	"msDS-ManagedPassword", "trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing", "currentValue", "priorValue",
	"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
	"msFVE-RecoveryPassword", "msFVE-KeyPackage", "msTPM-OwnerInformation",
	"msPKIAccountCredentials", "msPKIDPAPIMasterKeys",
	"pwdHistory", "passwordHistory", "authPassword", "sambaNTPassword", "sambaLMPassword", "sambaPasswordHistory", "krbPrincipalKey", "krbMKey", "ipaNTHash", "userPKCS12",
}

// mixedCase alternates the case of every letter ("uNiCoDePwD").
func mixedCase(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i%2 == 0 {
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	return b.String()
}

func TestNeverReturnedTableIsExactlyTheSpecifiedList(t *testing.T) {
	got := NeverReturnedAttributes()
	if len(got) != len(wantNeverReturned) {
		t.Fatalf("table has %d names, want %d", len(got), len(wantNeverReturned))
	}
	seen := map[string]bool{}
	for _, n := range got {
		if seen[strings.ToLower(n)] {
			t.Fatalf("%q listed twice", n)
		}
		seen[strings.ToLower(n)] = true
		if !slices.Contains(wantNeverReturned, n) {
			t.Fatalf("%q is not on the specified list (or spelled differently)", n)
		}
	}
	// The exported list is a copy.
	got[0] = "mail"
	if NeverReturnedAttributes()[0] == "mail" {
		t.Fatal("NeverReturnedAttributes returned the table itself")
	}
}

func TestNeverReturnedMatchesEveryCaseAndOption(t *testing.T) {
	for _, name := range wantNeverReturned {
		for _, v := range []string{name, strings.ToUpper(name), strings.ToLower(name), mixedCase(name),
			name + ";binary", strings.ToUpper(name) + ";range=0-1499", mixedCase(name) + ";x-opt;binary"} {
			canonical, ok := neverReturnedName(v)
			if !ok || canonical != name || !isNeverReturned(v) {
				t.Errorf("%q not matched (got %q, %v)", v, canonical, ok)
			}
		}
	}
	for _, v := range []string{"", "mail", "member;range=0-1499", "objectGUID", "unicodePwdX", "xunicodePwd", "pwd", "password", "userPassword2", ";unicodePwd"} {
		if isNeverReturned(v) {
			t.Errorf("%q matched", v)
		}
	}
}

// The attributes the bridge reads for its own use, and its defaults, are
// not on the list: the control does not change what the bridge can read
// internally (object GUID, memberOf, lockout policy, rootDSE).
func TestNeverReturnedLeavesInternalReadsAlone(t *testing.T) {
	lists := map[string][]string{
		"internalUserAttributes":    internalUserAttributes,
		"rootDSEAttributes":         rootDSEAttributes,
		"lockout":                   {"lockoutThreshold", "lockoutDuration", "msDS-LockoutThreshold", "msDS-LockoutDuration", "msDS-ResultantPSO"},
		"group lookup":              {"objectGUID", "entryUUID", "objectSid", "primaryGroupID", "member", "memberOf"},
		"DefaultAllowedAttributes":  DefaultAllowedAttributes,
		"defaultLoginAttributes":    defaultLoginAttributes,
		"defaultVerifyAttributes":   defaultVerifyAttributes,
		"loginAttributeCandidates":  loginAttributeCandidates,
		"DefaultGroupNameAttribute": {DefaultGroupNameAttribute},
	}
	for label, names := range lists {
		for _, n := range names {
			if isNeverReturned(n) {
				t.Errorf("%s: %q is on the never-returned list", label, n)
			}
		}
	}
	cfg, err := parse(t, baseConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.DroppedSecretAttributes()) != 0 || len(cfg.LDAP.AllowedAttributes) != len(DefaultAllowedAttributes) {
		t.Fatalf("defaults changed: dropped %v, allowed %v", cfg.DroppedSecretAttributes(), cfg.LDAP.AllowedAttributes)
	}
}

func secretAllowList() []string {
	return append(slices.Clone(DefaultAllowedAttributes),
		"UNICODEPWD", "unicodePwd;binary", "userpassword", "msLAPS-Password;range=0-1", "Ms-Mcs-AdmPwd", "unicodePwd")
}

func TestConfigDropsNeverReturnedAllowedAttributes(t *testing.T) {
	m := baseConfig(t)
	ldapSection(m)["allowed_attributes"] = secretAllowList()
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatalf("a secret name on the allow-list must not stop the bridge: %v", err)
	}
	if !slices.Equal(cfg.LDAP.AllowedAttributes, DefaultAllowedAttributes) {
		t.Fatalf("allowed = %v", cfg.LDAP.AllowedAttributes)
	}
	want := []string{"unicodePwd", "userPassword", "msLAPS-Password", "ms-Mcs-AdmPwd"}
	if got := cfg.DroppedSecretAttributes(); !slices.Equal(got, want) {
		t.Fatalf("dropped = %v, want %v", got, want)
	}
	e := cfg.Effective()
	if !slices.Equal(e.LDAP.DroppedSecretAttributes, want) {
		t.Fatalf("effective dropped = %v", e.LDAP.DroppedSecretAttributes)
	}
	for _, a := range e.LDAP.AllowedAttributes {
		if isNeverReturned(a) {
			t.Fatalf("effective allow-list still has %q", a)
		}
	}
	// The same through the path that does not read the bind password.
	raw := writeFile(t, t.TempDir(), "bridge.json", mustJSON(t, m))
	cfg2, err := LoadConfigWithoutSecrets(raw)
	if err != nil || !slices.Equal(cfg2.DroppedSecretAttributes(), want) {
		t.Fatalf("without secrets: %v %v", err, cfg2)
	}
	// An invalid name that is not secret is still refused.
	ldapSection(m)["allowed_attributes"] = []string{"mail", "unicodePwd", "bad name"}
	if _, err := parse(t, m); err == nil || !strings.Contains(err.Error(), "invalid attribute name") {
		t.Fatalf("invalid name: %v", err)
	}
}

func TestConfigRefusesNeverReturnedInVerifySettings(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{"login_attributes", func(m map[string]any) { m["login_attributes"] = []string{"sAMAccountName", "UnicodePwd"} }, `login_attributes: "unicodePwd"`},
		{"default_attributes", func(m map[string]any) { m["default_attributes"] = []string{"mail", "ntPwdHistory"} }, `default_attributes: "ntPwdHistory"`},
		{"default_attributes with option", func(m map[string]any) { m["default_attributes"] = []string{"userPassword;binary"} }, `default_attributes: "userPassword"`},
		{"group_name_attribute", func(m map[string]any) { m["group_name_attribute"] = "msDS-ManagedPassword" }, `group_name_attribute: "msDS-ManagedPassword"`},
		{"user_filter equality", func(m map[string]any) { m["user_filter"] = "(&(objectClass=user)(unicodePwd=x))" }, `user_filter: "unicodePwd"`},
		{"user_filter presence", func(m map[string]any) { m["user_filter"] = "(|(objectClass=user)(USERPASSWORD=*))" }, `user_filter: "userPassword"`},
		{"user_filter substring", func(m map[string]any) { m["user_filter"] = "(ms-mcs-admpwd=a*)" }, `user_filter: "ms-Mcs-AdmPwd"`},
		{"user_filter not and ordering", func(m map[string]any) { m["user_filter"] = "(!(msLAPS-Password>=a))" }, `user_filter: "msLAPS-Password"`},
		{"user_filter extensible", func(m map[string]any) {
			m["user_filter"] = "(msFVE-RecoveryPassword:1.2.840.113556.1.4.803:=1)"
		}, `user_filter: "msFVE-RecoveryPassword"`},
		{"user_filter option", func(m map[string]any) { m["user_filter"] = "(unicodePwd;binary=*)" }, `user_filter: "unicodePwd"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := baseConfig(t)
			// Listing the name on the allow-list does not make it usable.
			ldapSection(m)["allowed_attributes"] = secretAllowList()
			tc.mutate(m)
			_, err := parse(t, m)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "secret-bearing") {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func secretHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessConfig(t, nil, func(m map[string]any) {
		ldapSection(m)["allowed_attributes"] = secretAllowList()
	})
}

func TestNewLogsDroppedSecretAttributesOnce(t *testing.T) {
	h := secretHarness(t)
	logs := h.logs.String()
	if n := strings.Count(logs, `"msg":"bridge_config_secret_attribute_dropped"`); n != 1 {
		t.Fatalf("%d warning events in %s", n, logs)
	}
	if !strings.Contains(logs, `"count":4`) || !strings.Contains(logs, `"names":["unicodePwd","userPassword","msLAPS-Password","ms-Mcs-AdmPwd"]`) {
		t.Fatalf("event fields: %s", logs)
	}
	if !strings.Contains(logs, `"level":"WARN"`) {
		t.Fatalf("not a warning: %s", logs)
	}
	if h2 := newHarness(t); strings.Contains(h2.logs.String(), "secret_attribute") {
		t.Fatalf("warning without dropped names: %s", h2.logs.String())
	}
}

func TestSearchRefusesNeverReturnedAttributes(t *testing.T) {
	cases := []struct {
		name   string
		body   map[string]any
		reason string
	}{
		{"requested", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"mail", "unicodePwd"}}, "attribute_not_allowed"},
		{"requested mixed case", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"UnIcOdEpWd"}}, "attribute_not_allowed"},
		{"requested with range", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"msLAPS-Password;range=0-1499"}}, "attribute_not_allowed"},
		{"requested with binary", map[string]any{"scope": "sub", "filter": "(mail=*)", "attributes": []string{"unicodePwd;binary"}}, "attribute_not_allowed"},
		{"filter equality", map[string]any{"scope": "sub", "filter": "(unicodePwd=x)"}, "filter_attribute_not_allowed"},
		{"filter presence", map[string]any{"scope": "sub", "filter": "(&(mail=*)(userPassword=*))"}, "filter_attribute_not_allowed"},
		{"filter substring", map[string]any{"scope": "sub", "filter": "(ms-Mcs-AdmPwd=a*b)"}, "filter_attribute_not_allowed"},
		{"filter ordering in not", map[string]any{"scope": "sub", "filter": "(!(msLAPS-Password<=m))"}, "filter_attribute_not_allowed"},
		{"filter approx", map[string]any{"scope": "sub", "filter": "(supplementalCredentials~=x)"}, "filter_attribute_not_allowed"},
		{"filter extensible", map[string]any{"scope": "sub", "filter": "(unicodePwd:1.2.840.113556.1.4.803:=1)"}, "filter_attribute_not_allowed"},
		{"filter mixed case", map[string]any{"scope": "sub", "filter": "(|(mail=x)(USERPASSWORD=*))"}, "filter_attribute_not_allowed"},
		{"filter binary option", map[string]any{"scope": "sub", "filter": "(unicodePwd;binary=*)"}, "filter_attribute_not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := secretHarness(t)
			w := h.search(tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s", w.Code, w.Body)
			}
			if got := decode[errorBody](t, w); got.Error != "invalid_request" {
				t.Fatalf("body = %+v", got)
			}
			if len(h.dir.calls) != 0 {
				t.Fatal("directory was called for a rejected request")
			}
			if !strings.Contains(h.logs.String(), `"reason":"`+tc.reason+`"`) {
				t.Fatalf("expected reason %q in logs: %s", tc.reason, h.logs.String())
			}
		})
	}
}

// secretEntry is what a misbehaving directory might send.
func secretEntry() ldapconn.Entry {
	return ldapconn.Entry{DN: "CN=Ada,DC=corp,DC=example", Attributes: []ldapconn.Attribute{
		{Name: "mail", Values: [][]byte{[]byte("ada@corp.example")}},
		{Name: "unicodePwd", Values: [][]byte{[]byte("SECRET-VALUE-1")}},
		{Name: "UserPassword;binary", Values: [][]byte{[]byte("SECRET-VALUE-2")}},
		{Name: "msLAPS-Password;range=0-*", Values: [][]byte{[]byte("SECRET-VALUE-3")}},
		{Name: "ms-mcs-admpwd", Values: [][]byte{[]byte("SECRET-VALUE-4")}},
	}}
}

func TestSearchOutputNeverHasNeverReturnedAttributes(t *testing.T) {
	h := secretHarness(t)
	h.dir.result = &ldapconn.SearchResult{Entries: []ldapconn.Entry{secretEntry()}}
	// No attributes: the effective allow-list is requested.
	w := h.search(map[string]any{"scope": "sub", "filter": "(mail=*)"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "SECRET-VALUE") || strings.Contains(strings.ToLower(w.Body.String()), "password") ||
		strings.Contains(strings.ToLower(w.Body.String()), "unicodepwd") || strings.Contains(strings.ToLower(w.Body.String()), "admpwd") {
		t.Fatalf("secret returned: %s", w.Body)
	}
	got := decode[searchResponseBody](t, w)
	if len(got.Entries) != 1 || got.Entries[0].Attributes["mail"].Values[0] != "ada@corp.example" {
		t.Fatalf("entries = %+v", got.Entries)
	}
	for _, a := range h.dir.calls[0].Attributes {
		if isNeverReturned(a) {
			t.Fatalf("asked the directory for %q", a)
		}
	}
	// The local tools (Query, Lookup) share the output path.
	res, err := h.srv.Query(context.Background(), Query{Scope: "sub", Filter: "(mail=*)"})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := h.srv.Lookup(context.Background(), "mail", "ada@corp.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*QueryResult{res, res2} {
		for _, e := range r.Entries {
			for _, a := range e.Attributes {
				if isNeverReturned(a.Name) {
					t.Fatalf("query returned %q", a.Name)
				}
			}
		}
	}
	// Query and the request checks refuse the same names.
	if _, err := h.srv.Query(context.Background(), Query{Scope: "sub", Filter: "(unicodePwd=*)"}); QueryFailure(err) != "filter_attribute_not_allowed" {
		t.Fatalf("query filter: %v", err)
	}
	if _, err := h.srv.Query(context.Background(), Query{Scope: "sub", Filter: "(mail=*)", Attributes: []string{"userPassword"}}); QueryFailure(err) != "attribute_not_allowed" {
		t.Fatalf("query attributes: %v", err)
	}
}

// The output filter holds on its own, even if a never-returned name were
// on the allow-list and requested (defence in depth behind the load-time
// drop and the request checks).
func TestFormatEntryDropsNeverReturnedEvenIfAllowedAndRequested(t *testing.T) {
	h := newHarness(t)
	requested := map[string]bool{"mail": true}
	for _, n := range []string{"unicodePwd", "userPassword", "msLAPS-Password", "ms-Mcs-AdmPwd"} {
		h.srv.allow[strings.ToLower(n)] = n
		requested[strings.ToLower(n)] = true
	}
	out := h.srv.formatEntry(secretEntry(), requested)
	if len(out.Attributes) != 1 || out.Attributes["mail"].Values[0] != "ada@corp.example" {
		t.Fatalf("attributes = %+v", out.Attributes)
	}
}

func TestVerifyRefusesAndNeverReturnsNeverReturnedAttributes(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{sendAll: true, mutate: func(m map[string]any) {
		ldapSection(m)["allowed_attributes"] = secretAllowList()
	}})
	for _, in := range []testclient.Input{
		{Login: "ada", Password: ldaptest.AdaPass, Attributes: []string{"mail", "unicodePwd"}},
		{Login: "ada", Password: ldaptest.AdaPass, Attributes: []string{"UNICODEPWD"}},
		{Login: "ada", Password: ldaptest.AdaPass, Attributes: []string{"unicodePwd;binary"}},
		{Login: "ada", Password: ldaptest.AdaPass, LoginAttributes: []string{"unicodePwd"}},
		{Login: "ada", Password: ldaptest.AdaPass, LoginAttributes: []string{"userPassword"}},
	} {
		h.ldap.ResetOps()
		if status, r := h.call(in); status != http.StatusBadRequest || r.Error != "invalid_request" {
			t.Fatalf("%+v: status %d %+v", in.Attributes, status, r)
		}
		if len(h.ldap.Ops()) != 0 {
			t.Fatalf("%+v reached the directory", in.Attributes)
		}
	}
	if strings.Contains(h.logs.String(), ldaptest.AdaPass) {
		t.Fatal("password logged")
	}
	// The directory sends every attribute, unicodePwd included; the
	// response carries none of the never-returned ones. Default attributes
	// and an explicit list both go through the output filter.
	for _, attrs := range [][]string{nil, {"mail", "sAMAccountName"}} {
		r := h.ok(testclient.Input{Login: "ada", Password: ldaptest.AdaPass, Attributes: attrs, Groups: "none"})
		if r.Result != ResultOK || r.User == nil || len(r.User.Attributes) == 0 {
			t.Fatalf("result = %+v", r)
		}
		for name := range r.User.Attributes {
			if isNeverReturned(name) {
				t.Fatalf("verify returned %q", name)
			}
		}
		if r.User.ObjectGUID == "" {
			t.Fatal("internal objectGUID read was affected")
		}
	}
	// The fixture's unicodePwd value never reaches a lookup either.
	res, err := h.srv.Lookup(context.Background(), "sAMAccountName", "ada")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Entries {
		for _, a := range e.Attributes {
			if isNeverReturned(a.Name) || slices.Contains(a.Values, "never-returned") {
				t.Fatalf("lookup returned %q", a.Name)
			}
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
