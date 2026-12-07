package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
)

// issuer serves a JWKS over TLS; its TLS port doubles as an "LDAPS" server
// for the handshake check (ProbeTLS only needs a TLS handshake).
func issuer(t *testing.T, date func() time.Time) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if date != nil {
			w.Header().Set("Date", date().UTC().Format(http.TimeFormat))
		}
		if r.URL.Path == "/.well-known/jwks.json" {
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func byName(reports []Report) map[string]Report {
	m := map[string]Report{}
	for _, r := range reports {
		m[r.Name] = r
	}
	return m
}

func TestControlPlaneAndClockSkew(t *testing.T) {
	now := time.Now()
	cases := []struct {
		offset time.Duration
		status string
	}{
		{0, StatusOK},
		{-45 * time.Second, StatusWarn},
		{45 * time.Second, StatusWarn},
		{-200 * time.Second, StatusFail},
	}
	for _, tc := range cases {
		srv := issuer(t, func() time.Time { return now.Add(tc.offset) })
		reports := byName(Run(context.Background(), Options{
			SkipEgress: true, ControlPlane: srv.URL, HTTPClient: srv.Client(),
			Now: func() time.Time { return now },
		}))
		https := reports["control_plane_https"]
		if https.Status != StatusOK || !strings.Contains(https.Detail, "HTTP 404") || !strings.Contains(https.Detail, "TLS 1.") {
			t.Fatalf("https = %+v", https)
		}
		clock := reports["clock_skew"]
		if clock.Status != tc.status {
			t.Fatalf("offset %s: clock = %+v", tc.offset, clock)
		}
		if tc.status != StatusOK && clock.Hint == "" {
			t.Fatalf("no hint: %+v", clock)
		}
		if clock.Failed() != (tc.status == StatusFail) || clock.OK != (tc.status != StatusFail) {
			t.Fatalf("OK/Failed inconsistent: %+v", clock)
		}
		if p := reports["proxy:control_plane"]; p.Status != StatusOK || p.Detail == "" {
			t.Fatalf("proxy = %+v", p)
		}
	}
}

func TestControlPlaneUnreachableSkipsClock(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	reports := byName(Run(context.Background(), Options{SkipEgress: true, ControlPlane: "https://" + addr}))
	if r := reports["control_plane_https"]; r.Status != StatusFail || !strings.HasPrefix(r.Detail, "connect_failed") || r.Hint == "" || r.OK {
		t.Fatalf("https = %+v", r)
	}
	if r := reports["clock_skew"]; r.Status != StatusSkipped || r.Failed() {
		t.Fatalf("clock = %+v", r)
	}
}

func TestNoControlPlaneSkips(t *testing.T) {
	reports := Run(context.Background(), Options{SkipEgress: true})
	if len(reports) != 3 {
		t.Fatalf("reports = %+v", reports)
	}
	for _, r := range reports {
		if r.Status != StatusSkipped || !r.OK {
			t.Fatalf("report = %+v", r)
		}
	}
	bad := byName(Run(context.Background(), Options{SkipEgress: true, ControlPlane: "https://user:pw@cp.example"}))
	if r := bad["control_plane_https"]; r.Status != StatusFail || strings.Contains(r.Detail, "pw") {
		t.Fatalf("credentials URL = %+v", r)
	}
}

// bridgeConfig writes a bridge config pointing at srv for both the issuer
// and the "directory", and returns its path.
func bridgeConfig(t *testing.T, srv *httptest.Server, ldapAddr string, passwordEnv string) string {
	t.Helper()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ldap := map[string]any{
		"url":     "ldaps://" + ldapAddr,
		"ca_file": ca,
		"bind_dn": "CN=svc,DC=corp,DC=example",
		"base_dn": "DC=corp,DC=example",
	}
	if passwordEnv != "" {
		ldap["bind_password_env"] = passwordEnv
	} else {
		pw := filepath.Join(dir, "pw")
		if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ldap["bind_password_file"] = pw
	}
	raw, _ := json.Marshal(map[string]any{"issuer": srv.URL, "connector_id": "conn_abc", "ldap": ldap,
		"timeouts": map[string]string{"dial": "2s", "tls_handshake": "2s", "operation": "1s"}})
	path := filepath.Join(dir, "bridge.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBridgeChecksWithoutSecrets(t *testing.T) {
	srv := issuer(t, nil)
	t.Setenv("VERIFYX_DOCTOR_TEST_PW", "doctor-env-secret")
	path := bridgeConfig(t, srv, srv.Listener.Addr().String(), "VERIFYX_DOCTOR_TEST_PW")
	reports := Run(context.Background(), Options{SkipEgress: true, BridgeConfig: path, ConnectorID: "conn_abc", HTTPClient: srv.Client()})
	m := byName(reports)
	for name, want := range map[string]string{
		"bridge_config": StatusOK, "proxy:jwks": StatusOK, "bridge_jwks": StatusOK,
		"ldap_tcp": StatusOK, "ldap_tls": StatusOK, "ldap_bind": StatusSkipped, "ldap_base_dn": StatusSkipped,
	} {
		if m[name].Status != want {
			t.Errorf("%s = %+v, want %s", name, m[name], want)
		}
	}
	if !strings.Contains(m["bridge_jwks"].Detail, "1 ES256 key") {
		t.Fatalf("jwks = %+v", m["bridge_jwks"])
	}
	if !strings.Contains(m["ldap_tls"].Detail, "TLS 1.") || !strings.Contains(m["ldap_tls"].Detail, "expires") {
		t.Fatalf("tls = %+v", m["ldap_tls"])
	}
	if os.Getenv("VERIFYX_DOCTOR_TEST_PW") != "doctor-env-secret" {
		t.Fatal("the bind password variable was read and cleared without secrets")
	}
	raw, _ := json.Marshal(reports)
	for _, secret := range []string{"doctor-env-secret", "CN=svc", "DC=corp"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("report contains %q: %s", secret, raw)
		}
	}
}

func TestBridgeCertificateExpiryWarns(t *testing.T) {
	srv := issuer(t, nil)
	path := bridgeConfig(t, srv, srv.Listener.Addr().String(), "")
	expiry := srv.Certificate().NotAfter
	m := byName(Run(context.Background(), Options{
		SkipEgress: true, BridgeConfig: path, HTTPClient: srv.Client(),
		Now: func() time.Time { return expiry.Add(-10 * 24 * time.Hour) },
	}))
	if r := m["ldap_tls"]; r.Status != StatusWarn || r.Hint == "" {
		t.Fatalf("tls = %+v", r)
	}
}

func TestBridgeBindFailureSkipsBaseRead(t *testing.T) {
	srv := issuer(t, nil)
	path := bridgeConfig(t, srv, srv.Listener.Addr().String(), "")
	m := byName(Run(context.Background(), Options{SkipEgress: true, BridgeConfig: path, HTTPClient: srv.Client(), WithSecrets: true}))
	if m["ldap_tls"].Status != StatusOK || m["ldap_bind"].Status != StatusFail || m["ldap_base_dn"].Status != StatusSkipped {
		t.Fatalf("bind = %+v, base = %+v", m["ldap_bind"], m["ldap_base_dn"])
	}
}

func TestBridgeDependentChecksSkipped(t *testing.T) {
	srv := issuer(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().String()
	_ = ln.Close()
	m := byName(Run(context.Background(), Options{SkipEgress: true, BridgeConfig: bridgeConfig(t, srv, refused, ""), HTTPClient: srv.Client()}))
	if m["ldap_tcp"].Status != StatusFail || m["bridge_jwks"].Status != StatusOK {
		t.Fatalf("tcp = %+v jwks = %+v", m["ldap_tcp"], m["bridge_jwks"])
	}
	for _, name := range []string{"ldap_tls", "ldap_bind", "ldap_base_dn"} {
		if m[name].Status != StatusSkipped || m[name].Detail == "" {
			t.Fatalf("%s = %+v", name, m[name])
		}
	}

	// Invalid config: everything after it is skipped.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"issuer":"http://x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reports := Run(context.Background(), Options{SkipEgress: true, BridgeConfig: bad})
	m = byName(reports)
	if m["bridge_config"].Status != StatusFail {
		t.Fatalf("config = %+v", m["bridge_config"])
	}
	for _, name := range []string{"proxy:jwks", "bridge_jwks", "ldap_tcp", "ldap_tls", "ldap_bind", "ldap_base_dn"} {
		if m[name].Status != StatusSkipped {
			t.Fatalf("%s = %+v", name, m[name])
		}
	}

	// Connector mismatch is a config failure.
	m = byName(Run(context.Background(), Options{SkipEgress: true, BridgeConfig: bridgeConfig(t, srv, refused, ""), ConnectorID: "other", HTTPClient: srv.Client()}))
	if m["bridge_config"].Status != StatusFail {
		t.Fatalf("mismatch = %+v", m["bridge_config"])
	}
}

func TestLegacyReportWithoutStatus(t *testing.T) {
	if !(Report{OK: false}).Failed() || (Report{OK: true}).Failed() {
		t.Fatal("Failed() must fall back to OK")
	}
}

// TestPreloadedBridgeConfig: the running agent's config (whose password
// variable is already cleared) still lets the bind check run.
func TestPreloadedBridgeConfig(t *testing.T) {
	srv := issuer(t, nil)
	t.Setenv("VERIFYX_DOCTOR_PRELOAD_PW", "preload-secret")
	cfg, err := bridge.LoadConfig(bridgeConfig(t, srv, srv.Listener.Addr().String(), "VERIFYX_DOCTOR_PRELOAD_PW"))
	if err != nil {
		t.Fatal(err)
	}
	if _, set := os.LookupEnv("VERIFYX_DOCTOR_PRELOAD_PW"); set {
		t.Fatal("LoadConfig did not clear the variable")
	}
	m := byName(Run(context.Background(), Options{SkipEgress: true, Bridge: cfg, WithSecrets: true, HTTPClient: srv.Client()}))
	if m["bridge_config"].Status != StatusOK || m["ldap_tls"].Status != StatusOK {
		t.Fatalf("config = %+v tls = %+v", m["bridge_config"], m["ldap_tls"])
	}
	// The bind runs (and fails against a server that is not LDAP) instead
	// of failing to find the password.
	if r := m["ldap_bind"]; r.Status != StatusFail || strings.Contains(r.Detail, "password") {
		t.Fatalf("bind = %+v", r)
	}
}

// A secret-bearing name on the allow-list is a warning on the config check,
// not a failure: the later checks still run.
func TestBridgeConfigWarnsOnDroppedSecretAttributes(t *testing.T) {
	srv := issuer(t, nil)
	path := bridgeConfig(t, srv, srv.Listener.Addr().String(), "")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["ldap"].(map[string]any)["allowed_attributes"] = []string{"mail", "cn", "unicodePwd", "MS-MCS-ADMPWD;binary"}
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m := byName(Run(context.Background(), Options{SkipEgress: true, BridgeConfig: path, HTTPClient: srv.Client()}))
	r := m["bridge_config"]
	if r.Status != StatusWarn || !strings.Contains(r.Detail, "2 secret-bearing attribute(s)") ||
		!strings.Contains(r.Detail, "unicodePwd, ms-Mcs-AdmPwd") || !strings.Contains(r.Hint, "remove these names from ldap.allowed_attributes") {
		t.Fatalf("config = %+v", r)
	}
	if m["bridge_jwks"].Status != StatusOK {
		t.Fatalf("later checks must still run: jwks = %+v", m["bridge_jwks"])
	}
}

// SkipDirectory keeps the bridge config, issuer and HPKE key checks and
// reports nothing that would contact the directory.
func TestBridgeChecksSkipDirectory(t *testing.T) {
	srv := issuer(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().String()
	_ = ln.Close()
	m := byName(Run(context.Background(), Options{SkipEgress: true, BridgeConfig: bridgeConfig(t, srv, refused, ""),
		StateDir: t.TempDir(), HTTPClient: srv.Client(), SkipDirectory: true}))
	for name, want := range map[string]string{"bridge_config": StatusOK, "proxy:jwks": StatusOK, "bridge_jwks": StatusOK,
		"bridge_hpke_key": StatusWarn} {
		if m[name].Status != want {
			t.Errorf("%s = %+v, want %s", name, m[name], want)
		}
	}
	for _, name := range []string{"ldap_tcp", "ldap_tls", "ldap_bind", "ldap_base_dn", "ldap_lockout_policy"} {
		if r, ok := m[name]; ok {
			t.Errorf("%s reported with SkipDirectory: %+v", name, r)
		}
	}
}
