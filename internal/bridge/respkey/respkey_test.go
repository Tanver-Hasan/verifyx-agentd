package respkey_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/testclient"
)

// The worked vector of package bridge's "Response signatures" section.
// The private key is the P-256 key of RFC 6979 appendix A.2.5.
const (
	vecD    = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
	vecX    = "YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y"
	vecY    = "eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"
	vecKID  = "DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0"
	vecJTI  = "8f14e45f-ceea-467f-a8a5-5e1d2c3b4a59"
	vecBody = `{"status":"ok"}`
	vecHash = "op7isVxJQxHFJSF2bkSvVqOtIkjnqKtGXlIGRjwT0og"
	vecIAT  = 1796083200
	vecJWS  = "eyJhbGciOiJFUzI1NiIsImtpZCI6IkRPdnh2SmlBZElxVldJa0Z0NWhEdEN1blhMRjBCVjQtSkd2NGYtQUxTbTAiLCJ0eXAiOiJ2ZXJpZnl4LWJyaWRnZS1yZXNwb25zZStqd3MifQ" +
		".eyJqdGkiOiI4ZjE0ZTQ1Zi1jZWVhLTQ2N2YtYThhNS01ZTFkMmMzYjRhNTkiLCJzdGF0dXMiOjIwMCwiYm9keV9zaGEyNTYiOiJvcDdpc1Z4SlF4SEZKU0YyYmtTdlZxT3RJa2pucUt0R1hsSUdSandUMG9nIiwiaWF0IjoxNzk2MDgzMjAwfQ" +
		".vSOgT6v_M_gXJisc7Hzb2QUTMGxmFgbfu7f1JRqcJzkv8J1GvPvUKmffLFRWUkMWWgc7IspncAYUEDEajulK0Q"
)

func b64d(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeVectorKey writes a key file holding the vector's private key.
func writeVectorKey(t *testing.T) string {
	t.Helper()
	d, _ := hex.DecodeString(vecD)
	doc := `{"version":1,"alg":"ES256","current":{"private_key":"` + base64.RawURLEncoding.EncodeToString(d) + `","created_at":"2026-12-01T00:00:00Z"}}`
	path := filepath.Join(t.TempDir(), respkey.FileName)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWorkedVector(t *testing.T) {
	r, err := respkey.Load(writeVectorKey(t), respkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	k := r.Current()
	if base64.RawURLEncoding.EncodeToString(k.X) != vecX || base64.RawURLEncoding.EncodeToString(k.Y) != vecY || k.KID != vecKID {
		t.Fatalf("public key or kid changed: %+v", k)
	}
	// kid is the RFC 7638 thumbprint, computed here by hand: the required
	// members in lexicographic order, no white space.
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + vecX + `","y":"` + vecY + `"}`))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != vecKID {
		t.Fatal("kid is not the RFC 7638 thumbprint")
	}
	if respkey.BodySHA256([]byte(vecBody)) != vecHash {
		t.Fatal("body hash changed")
	}
	// The checked-in JWS verifies at its iat (ECDSA is randomised, so the
	// bytes of a fresh signature differ; verification is what is checked).
	at := time.Unix(vecIAT, 0)
	keys := []respkey.PublicKey{{KID: vecKID, X: b64d(t, vecX), Y: b64d(t, vecY)}}
	if err := testclient.VerifyResponse(vecJWS, keys, vecJTI, 200, []byte(vecBody), at); err != nil {
		t.Fatalf("vector does not verify: %v", err)
	}
	parts := strings.Split(vecJWS, ".")
	if string(b64d(t, parts[0])) != `{"alg":"ES256","kid":"`+vecKID+`","typ":"verifyx-bridge-response+jws"}` {
		t.Fatalf("protected header = %s", b64d(t, parts[0]))
	}
	if string(b64d(t, parts[1])) != `{"jti":"`+vecJTI+`","status":200,"body_sha256":"`+vecHash+`","iat":1796083200}` {
		t.Fatalf("payload = %s", b64d(t, parts[1]))
	}
	for name, c := range map[string]struct {
		jti    string
		status int
		body   string
	}{"jti": {"other", 200, vecBody}, "status": {vecJTI, 502, vecBody}, "body": {vecJTI, 200, `{"status":"ok" }`}} {
		if err := testclient.VerifyResponse(vecJWS, keys, c.jti, c.status, []byte(c.body), at); !errors.Is(err, testclient.ErrResponseSignature) {
			t.Fatalf("vector verified with another %s: %v", name, err)
		}
	}
	// A fresh signature with the same key verifies too.
	sig, err := r.Sign(vecJTI, 200, []byte(vecBody))
	if err != nil {
		t.Fatal(err)
	}
	if err := testclient.VerifyResponse(sig, keys, vecJTI, 200, []byte(vecBody), time.Now()); err != nil {
		t.Fatalf("fresh signature: %v", err)
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestPersistenceAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), respkey.FileName)
	if _, err := respkey.Load(path, respkey.Options{}); !errors.Is(err, respkey.ErrNoKey) {
		t.Fatalf("missing file: %v", err)
	}
	if exists, err := respkey.Stat(path); exists || err != nil {
		t.Fatalf("Stat missing: %v %v", exists, err)
	}
	r, err := respkey.LoadOrCreate(path, respkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := respkey.Load(path, respkey.Options{})
	if err != nil || again.Current().KID != r.Current().KID {
		t.Fatalf("reload: %v", err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), `"x"`) || strings.Contains(string(raw), "kid") {
		t.Fatal("file should hold only private keys and times")
	}
	if exists, err := respkey.Stat(path); !exists || err != nil {
		t.Fatalf("Stat: %v %v", exists, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o", fi.Mode().Perm())
		}
		_ = os.Chmod(path, 0o644)
		if _, err := respkey.Load(path, respkey.Options{}); err == nil {
			t.Fatal("group/world-readable key file accepted")
		}
		if _, err := respkey.LoadOrCreate(path, respkey.Options{}); err == nil {
			t.Fatal("LoadOrCreate replaced or accepted a too-open key file")
		}
		if exists, err := respkey.Stat(path); !exists || err == nil {
			t.Fatalf("Stat too open: %v %v", exists, err)
		}
		_ = os.Chmod(path, 0o600)
	}
	for name, doc := range map[string]string{
		"not json":      "nope",
		"other alg":     `{"version":1,"alg":"RS256","current":{"private_key":"AA","created_at":"2026-12-01T00:00:00Z"}}`,
		"unknown field": `{"version":1,"alg":"ES256","extra":1,"current":{"private_key":"AA","created_at":"2026-12-01T00:00:00Z"}}`,
		"short key":     `{"version":1,"alg":"ES256","current":{"private_key":"AAAA","created_at":"2026-12-01T00:00:00Z"}}`,
	} {
		p := filepath.Join(t.TempDir(), respkey.FileName)
		_ = os.WriteFile(p, []byte(doc), 0o600)
		if _, err := respkey.Load(p, respkey.Options{}); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestRotationGraceAndPrune(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), respkey.FileName)
	running, err := respkey.LoadOrCreate(path, respkey.Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	old := running.Current()
	c.t = c.t.Add(time.Hour)
	if _, err := respkey.Rotate(path, respkey.Options{Now: c.now}); err != nil {
		t.Fatal(err)
	}
	// The running agent signs with the old key until it refreshes.
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	keys := running.Keys()
	if len(keys) != 2 || keys[0].KID == old.KID || keys[0].NotAfter != nil || keys[1].KID != old.KID ||
		keys[1].NotAfter == nil || !keys[1].NotAfter.Equal(c.t.Add(respkey.DefaultPreviousKeyGrace)) {
		t.Fatalf("keys after rotate = %+v", keys)
	}
	sig, err := running.Sign("j", 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := testclient.VerifyResponse(sig, keys[:1], "j", 200, nil, c.t); err != nil {
		t.Fatalf("new key does not sign: %v", err)
	}
	if err := testclient.VerifyResponse(sig, keys[1:], "j", 200, nil, c.t); err == nil {
		t.Fatal("previous key signs after rotation")
	}
	// Past the grace period the previous key is dropped and removed.
	c.t = c.t.Add(respkey.DefaultPreviousKeyGrace)
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	if len(running.Keys()) != 1 {
		t.Fatalf("expired key still published: %+v", running.Keys())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "previous") {
		t.Fatal("expired previous key still on disk")
	}
	var f map[string]json.RawMessage
	if err := json.Unmarshal(raw, &f); err != nil || f["current"] == nil {
		t.Fatalf("file after prune: %v", err)
	}
	// The verifier refuses the rotated-out key once past its not_after.
	oldOnly := keys[1:]
	if err := testclient.VerifyResponse(sig, oldOnly, "j", 200, nil, c.t); err == nil {
		t.Fatal("key past not_after accepted")
	}
}

// Starts racing on a missing key file all end up with the key the file
// holds.
func TestLoadOrCreateConcurrentFirstStarts(t *testing.T) {
	for round := range 20 {
		path := filepath.Join(t.TempDir(), respkey.FileName)
		const n = 8
		kids := make([]string, n)
		errs := make([]error, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				r, err := respkey.LoadOrCreate(path, respkey.Options{})
				errs[i] = err
				if err == nil {
					kids[i] = r.Current().KID
				}
			})
		}
		close(start)
		wg.Wait()
		stored, err := respkey.Load(path, respkey.Options{})
		if err != nil {
			t.Fatalf("round %d: load: %v", round, err)
		}
		for i := range n {
			if errs[i] != nil {
				t.Fatalf("round %d: start %d: %v", round, i, errs[i])
			}
			if kids[i] != stored.Current().KID {
				t.Fatalf("round %d: start %d kept a key the file does not hold", round, i)
			}
		}
		entries, _ := os.ReadDir(filepath.Dir(path))
		if len(entries) != 1 {
			t.Fatalf("round %d: files left: %v", round, entries)
		}
	}
}

// signedBy reports which of keys verifies a fresh signature of r.
func signedBy(t *testing.T, r *respkey.Ring, at time.Time, keys ...respkey.PublicKey) string {
	t.Helper()
	sig, err := r.Sign("j", 200, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if testclient.VerifyResponse(sig, []respkey.PublicKey{k}, "j", 200, []byte("{}"), at) == nil {
			if r.SigningKID() != k.KID {
				t.Fatalf("SigningKID %s, signed with %s", r.SigningKID(), k.KID)
			}
			return k.KID
		}
	}
	t.Fatal("signed with no known key")
	return ""
}

// The ring signs only with a key the control plane confirmed: the current
// key on a first start (nothing confirmed), the previous key after a
// rotation until the new kid is confirmed, the new key from then on, and the
// current key again once the previous key's grace has passed.
func TestSigningKeyFollowsConfirmation(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), respkey.FileName)
	running, err := respkey.LoadOrCreate(path, respkey.Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	old := running.Current()
	// First start, no heartbeat answer yet: the current key signs.
	if got := signedBy(t, running, c.t, old); got != old.KID {
		t.Fatalf("first start signed with %s", got)
	}
	running.Confirm([]string{old.KID})

	c.t = c.t.Add(time.Hour)
	if _, err := respkey.Rotate(path, respkey.Options{Now: c.now}); err != nil {
		t.Fatal(err)
	}
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	keys := running.Keys()
	newKey := keys[0]
	// Before confirmation the previous (confirmed) key keeps signing.
	if got := signedBy(t, running, c.t, keys...); got != old.KID {
		t.Fatalf("before confirmation signed with %s, want the previous key", got)
	}
	// A heartbeat whose answer did not accept the keys ("rejected") confirms
	// nothing (the caller does not call Confirm), so the old key still signs.
	if got := signedBy(t, running, c.t, keys...); got != old.KID {
		t.Fatalf("after a rejected answer signed with %s", got)
	}
	// "stored": both kids sent are confirmed; the new key signs.
	running.Confirm([]string{newKey.KID, old.KID})
	if got := signedBy(t, running, c.t, keys...); got != newKey.KID {
		t.Fatalf("after confirmation signed with %s, want the new key", got)
	}

	// A rotation whose new kid is never confirmed: once the previous key's
	// grace has passed, the current key signs (there is nothing better).
	c.t = c.t.Add(time.Hour)
	if _, err := respkey.Rotate(path, respkey.Options{Now: c.now}); err != nil {
		t.Fatal(err)
	}
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	third := running.Keys()
	if got := signedBy(t, running, c.t, third...); got != newKey.KID {
		t.Fatalf("second rotation, before confirmation, signed with %s", got)
	}
	c.t = c.t.Add(respkey.DefaultPreviousKeyGrace)
	if err := running.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := signedBy(t, running, c.t, third[0]); got != third[0].KID {
		t.Fatalf("after the grace signed with %s", got)
	}
	// A restart forgets confirmations: the current key signs until the first
	// heartbeat answer confirms again.
	restarted, err := respkey.Load(path, respkey.Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if restarted.SigningKID() != third[0].KID {
		t.Fatalf("restart signs with %s", restarted.SigningKID())
	}
}
