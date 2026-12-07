package bridge

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldaptest"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

// Every route signs its answer, and the reference client verifies it
// against the published keys (the harness client has ResponseKeys set).
func TestResponseSignedOnEveryRoute(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	ctx := context.Background()
	if status, body, err := h.client.Get(ctx, routeHealth); err != nil || status != http.StatusOK {
		t.Fatalf("health: %d %s %v", status, body, err)
	}
	if status, body, err := h.client.Post(ctx, routeSearch, []byte(`{"scope":"sub","filter":"(sAMAccountName=ada)","attributes":["mail"]}`), testclient.NewJTI()); err != nil || status != http.StatusOK {
		t.Fatalf("search: %d %s %v", status, body, err)
	}
	if status, body, err := h.client.VerifyCredentials(ctx, testclient.Input{Login: "ada", Password: ldaptest.AdaPass, BridgeKey: h.ring.Current()}); err != nil || status != http.StatusOK {
		t.Fatalf("verify-credentials: %d %s %v", status, body, err)
	}
	if status, body, err := h.client.ResolveGroups(ctx, testclient.ResolveRequest{ObjectGUID: adaUUID}); err != nil || status != http.StatusOK {
		t.Fatalf("resolve-groups: %d %s %v", status, body, err)
	}
}

// Error bodies written after the token verified are signed too.
func TestResponseSignedOnErrorsAfterAuth(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	ctx := context.Background()
	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"bad search json":  {routeSearch, `{"filter":`, http.StatusBadRequest},
		"bad search scope": {routeSearch, `{"scope":"nope","filter":"(cn=*)"}`, http.StatusBadRequest},
		"bad verify":       {routeVerify, `{"login":""}`, http.StatusBadRequest},
		"bad resolve":      {routeResolve, `{"object_guid":"x"}`, http.StatusBadRequest},
	} {
		status, body, err := h.client.Post(ctx, c.path, []byte(c.body), testclient.NewJTI())
		if err != nil || status != c.want {
			t.Fatalf("%s: %d %s %v", name, status, body, err)
		}
	}
}

// A response refused before the token verified (401, 404) carries no
// signature: the bridge does not know a jti to bind it to.
func TestResponseUnsignedBeforeAuth(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, routeHealth, http.StatusUnauthorized},
		{http.MethodPost, routeResolve, http.StatusUnauthorized},
		{http.MethodGet, "/v1/nope", http.StatusNotFound},
	} {
		req, _ := http.NewRequest(c.method, h.client.BaseURL+c.path, strings.NewReader(`{}`))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want || resp.Header.Get(respkey.Header) != "" {
			t.Fatalf("%s %s: %d signature %q", c.method, c.path, resp.StatusCode, resp.Header.Get(respkey.Header))
		}
	}
	// The client that verifies refuses the unsigned 401.
	bad := *h.client
	bad.KeyID = "unknown"
	if status, _, err := bad.Get(context.Background(), routeHealth); status != http.StatusUnauthorized || !errors.Is(err, testclient.ErrResponseSignature) {
		t.Fatalf("unsigned 401 accepted: %d %v", status, err)
	}
}

// The reference client detects a changed body, a different jti, a
// different status, an unknown key, a missing signature and a stale iat.
func TestResponseTamperingDetected(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	r, err := h.client.Send(context.Background(), http.MethodGet, routeHealth, nil, testclient.NewJTI())
	if err != nil {
		t.Fatal(err)
	}
	keys := h.resp.Keys()
	now := time.Now()
	if err := r.Verify(keys, now); err != nil {
		t.Fatalf("genuine response refused: %v", err)
	}
	for name, mutate := range map[string]func(*testclient.Response){
		"body":      func(x *testclient.Response) { x.Body = append(append([]byte(nil), x.Body...), ' ') },
		"jti":       func(x *testclient.Response) { x.JTI = "other-jti" },
		"status":    func(x *testclient.Response) { x.Status = http.StatusBadGateway },
		"missing":   func(x *testclient.Response) { x.Signature = "" },
		"signature": func(x *testclient.Response) { x.Signature = x.Signature[:len(x.Signature)-4] + "AAAA" },
	} {
		c := *r
		mutate(&c)
		if err := c.Verify(keys, now); !errors.Is(err, testclient.ErrResponseSignature) {
			t.Fatalf("%s: tampered response accepted (%v)", name, err)
		}
	}
	if err := r.Verify(nil, now); !errors.Is(err, testclient.ErrResponseSignature) {
		t.Fatalf("unknown kid accepted: %v", err)
	}
	if err := r.Verify(keys, now.Add(testclient.MaxResponseAge+time.Minute)); !errors.Is(err, testclient.ErrResponseSignature) {
		t.Fatalf("stale iat accepted: %v", err)
	}
	other, err := respkey.LoadOrCreate(filepath.Join(t.TempDir(), respkey.FileName), respkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	forged := []respkey.PublicKey{other.Current()}
	forged[0].KID = keys[0].KID // the right kid with someone else's key
	if err := r.Verify(forged, now); !errors.Is(err, testclient.ErrResponseSignature) {
		t.Fatalf("signature verified with another key: %v", err)
	}
}

// After "bridge key rotate" and a refresh the new key signs; the previous
// key stays published with not_after. Nothing is confirmed in this test,
// so the current key signs (the confirmation rule is tested in respkey and
// cmd/verifyx-agentd).
func TestResponseKeyRotation(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{})
	old := h.resp.Current()
	path := filepath.Join(filepath.Dir(h.cfg.LDAP.BindPasswordFile), respkey.FileName)
	if _, err := respkey.Rotate(path, respkey.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := h.resp.Refresh(); err != nil {
		t.Fatal(err)
	}
	keys := h.resp.Keys()
	if len(keys) != 2 || keys[0].KID == old.KID || keys[1].KID != old.KID || keys[1].NotAfter == nil {
		t.Fatalf("keys after rotation: %+v", keys)
	}
	r, err := h.client.Send(context.Background(), http.MethodGet, routeHealth, nil, testclient.NewJTI())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify([]respkey.PublicKey{old}, time.Now()); !errors.Is(err, testclient.ErrResponseSignature) {
		t.Fatalf("previous key still signs: %v", err)
	}
	if err := r.Verify([]respkey.PublicKey{keys[0]}, time.Now()); err != nil {
		t.Fatalf("new key does not sign: %v", err)
	}
}

type failingSigner struct{}

func (failingSigner) Sign(string, int, []byte) (string, error) { return "", errors.New("boom") }

// A response that cannot be signed is replaced by an unsigned 500 with the
// generic error body; the handler's answer is never sent unsigned.
func TestResponseSignFailureIsUnsigned500(t *testing.T) {
	h := newVerifyHarness(t, vhOptions{signer: failingSigner{}})
	r, err := h.client.Send(context.Background(), http.MethodGet, routeHealth, nil, testclient.NewJTI())
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != http.StatusInternalServerError || r.Signature != "" || !strings.Contains(string(r.Body), `"internal_error"`) || strings.Contains(string(r.Body), "bridge_version") {
		t.Fatalf("sign failure: %d %q %s", r.Status, r.Signature, r.Body)
	}
}
