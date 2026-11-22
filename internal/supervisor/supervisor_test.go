package supervisor

import (
	"slices"
	"strings"
	"testing"
)

func TestChildEnvWithholdsUnlistedVariables(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin",
		"HOME=/home/agent",
		"HTTPS_PROXY=http://proxy:3128",
		"no_proxy=localhost",
		"TUNNEL_LOGLEVEL=debug",
		"TUNNEL_TOKEN=stale-token",
		"VERIFYX_LDAP_BIND_PW=directory-secret",
		"AWS_SECRET_ACCESS_KEY=cloud-secret",
		"VERIFYX_BRIDGE_CONFIG=/etc/verifyx/bridge.json",
	}
	got := childEnv(parent, "linux", "new-token")
	for _, want := range []string{"PATH=/usr/bin", "HOME=/home/agent", "HTTPS_PROXY=http://proxy:3128", "no_proxy=localhost", "TUNNEL_LOGLEVEL=debug", "TUNNEL_TOKEN=new-token"} {
		if !slices.Contains(got, want) {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
	for _, kv := range got {
		for _, secret := range []string{"directory-secret", "cloud-secret", "stale-token", "VERIFYX_"} {
			if strings.Contains(kv, secret) {
				t.Fatalf("child environment contains %q: %v", secret, got)
			}
		}
	}
	tokens := 0
	for _, kv := range got {
		if strings.HasPrefix(kv, "TUNNEL_TOKEN=") {
			tokens++
		}
	}
	if tokens != 1 {
		t.Fatalf("TUNNEL_TOKEN appears %d times", tokens)
	}
}

func TestChildEnvWindowsEssentialsCaseInsensitive(t *testing.T) {
	parent := []string{
		"Path=C:\\Windows\\system32",
		"SYSTEMROOT=C:\\Windows",
		"ComSpec=C:\\Windows\\system32\\cmd.exe",
		"tunnel_token=stale",
		"VERIFYX_LDAP_BIND_PW=directory-secret",
	}
	got := childEnv(parent, "windows", "new-token")
	for _, want := range []string{"Path=C:\\Windows\\system32", "SYSTEMROOT=C:\\Windows", "ComSpec=C:\\Windows\\system32\\cmd.exe", "TUNNEL_TOKEN=new-token"} {
		if !slices.Contains(got, want) {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
	if slices.Contains(got, "tunnel_token=stale") || slices.Contains(got, "VERIFYX_LDAP_BIND_PW=directory-secret") {
		t.Fatalf("withheld variable passed: %v", got)
	}
	// Linux semantics do not admit Windows-only names.
	if slices.Contains(childEnv(parent, "linux", "t"), "SYSTEMROOT=C:\\Windows") {
		t.Fatal("windows variable admitted on linux")
	}
}
