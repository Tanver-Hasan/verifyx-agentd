package bridge

import (
	"context"
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

func TestQueryUsesSearchValidation(t *testing.T) {
	h := newHarness(t)
	cases := map[string]Query{
		"filter_attribute_not_allowed": {Scope: "sub", Filter: "(userPassword=*)"},
		"attribute_not_allowed":        {Scope: "sub", Filter: "(cn=*)", Attributes: []string{"unicodePwd"}},
		"bad_scope":                    {Scope: "everything", Filter: "(cn=*)"},
		"bad_filter_length":            {Scope: "sub", Filter: ""},
		"malformed_filter":             {Scope: "sub", Filter: "(cn=*"},
		"dn_attributes_not_allowed":    {Scope: "sub", Filter: "(cn:dn:=x)"},
		"page_size_out_of_range":       {Scope: "sub", Filter: "(cn=*)", PageSize: 1000},
	}
	for want, q := range cases {
		_, err := h.srv.Query(context.Background(), q)
		if err == nil || !IsRejected(err) || QueryFailure(err) != want {
			t.Errorf("%s: got %v (%q)", want, err, QueryFailure(err))
		}
	}
	if len(h.dir.calls) != 0 {
		t.Fatalf("a rejected query reached the directory: %+v", h.dir.calls)
	}
}

func TestQuerySinglePageAndAllowListedOutput(t *testing.T) {
	h := newHarness(t)
	h.dir.result = &ldapconn.SearchResult{
		Entries: []ldapconn.Entry{{DN: "CN=Ann,DC=corp,DC=example", Attributes: []ldapconn.Attribute{
			{Name: "sAMAccountName", Values: [][]byte{[]byte("ann")}},
			{Name: "unicodePwd", Values: [][]byte{[]byte("never")}},
			{Name: "cn", Values: [][]byte{[]byte("Ann")}},
		}}},
		More: true,
	}
	res, err := h.srv.Query(context.Background(), Query{Scope: "sub", Filter: "(objectClass=*)", PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	call := h.dir.calls[0]
	if !call.SinglePage || call.Cursor != "" || call.BaseDN != "DC=corp,DC=example" || call.PageSize != 50 {
		t.Fatalf("directory request = %+v", call)
	}
	if !res.More || len(res.Entries) != 1 {
		t.Fatalf("result = %+v", res)
	}
	got := res.Entries[0].Attributes
	if len(got) != 2 || got[0].Name != "cn" || got[1].Name != "sAMAccountName" {
		t.Fatalf("attributes = %+v (must be allow-listed and sorted)", got)
	}
}

func TestLookupFilterEscapesRFC4515(t *testing.T) {
	h := newHarness(t)
	value := "a*b(c)d\\e\x00f"
	filter, err := h.srv.LookupFilter("samaccountname", value)
	if err != nil {
		t.Fatal(err)
	}
	if filter != `(sAMAccountName=a\2ab\28c\29d\5ce\00f)` {
		t.Fatalf("filter = %q", filter)
	}
	// It compiles to a single equality match whose value is the raw input.
	p, err := ldap.CompileFilter(filter)
	if err != nil || p.Tag != ldap.FilterEqualityMatch {
		t.Fatalf("compiled %v (%v)", p, err)
	}
	if got := ber.DecodeString(p.Children[1].Data.Bytes()); got != value {
		t.Fatalf("assertion value = %q", got)
	}
	for _, bad := range []struct{ attr, value string }{
		{"memberOf", "x"}, {"unicodePwd", "x"}, {"sAMAccountName", ""},
		{"sAMAccountName", strings.Repeat("a", 300)}, {"sAMAccountName", "\xff\xfe"},
	} {
		if _, err := h.srv.LookupFilter(bad.attr, bad.value); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if attrs := h.srv.LoginAttributes(); strings.Join(attrs, ",") != "sAMAccountName,userPrincipalName,mail,cn" {
		t.Fatalf("login attributes = %v", attrs)
	}
}

func TestLookupSendsEscapedFilter(t *testing.T) {
	h := newHarness(t)
	if _, err := h.srv.Lookup(context.Background(), "mail", "*)(objectClass=*"); err != nil {
		t.Fatal(err)
	}
	call := h.dir.calls[0]
	if call.Filter != `(mail=\2a\29\28objectClass=\2a)` || call.PageSize != 2 || !call.SinglePage {
		t.Fatalf("directory request = %+v", call)
	}
}

func TestEffectiveConfigHidesSecrets(t *testing.T) {
	m := baseConfig(t)
	l := ldapSection(m)
	delete(l, "bind_password_file")
	l["bind_password_env"] = "VERIFYX_EFFECTIVE_PW"
	t.Setenv("VERIFYX_EFFECTIVE_PW", "effective-secret")
	cfg, err := parse(t, m)
	if err != nil {
		t.Fatal(err)
	}
	e := cfg.Effective()
	if e.LDAP.BindDN != "set" || e.LDAP.BindPasswordSource != "environment variable VERIFYX_EFFECTIVE_PW" || e.LDAP.BaseDN != "DC=corp,DC=example" {
		t.Fatalf("effective = %+v", e.LDAP)
	}
	if strings.Contains(strings.ToLower(e.LDAP.BindPasswordSource+e.LDAP.BindDN), "svc-verifyx") {
		t.Fatal("bind DN leaked")
	}
}
