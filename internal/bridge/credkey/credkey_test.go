package credkey

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The worked vector from the package comment. Generated once with this
// package's Seal and checked in; the test opens it, so a Worker
// implementation can check its info/AAD construction and suite against it.
const (
	vecPrivate  = "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80910"
	vecPublic   = "622035c5a7e67684404d00bf10377dd44c0ab6dd5dea683f76a323ba73ee4429"
	vecKID      = "P3egX1-lp2cQ7JUYZ8dkvMcPdxYv9nkeAswzI9XNaZI"
	vecConnID   = "conn_example"
	vecIssuer   = "https://acme.verifyx.example"
	vecJTI      = "8f14e45f-ceea-467f-a8a5-5e1d2c3b4a59"
	vecLogin    = "ada@corp.example"
	vecPassword = "correct horse battery staple"
	vecInfo     = "001a766572696679782d6272696467652d70617373776f72642d7631000c636f6e6e5f6578616d706c65001c68747470733a2f2f61636d652e766572696679782e6578616d706c65"
	vecAAD      = "001e766572696679782d6272696467652d70617373776f72642d6161642d7631002438663134653435662d636565612d343637662d613861352d356531643263336234613539001061646140636f72702e6578616d706c65"
	vecEnc      = "6d61c72c8b337b5b67d5279ee1ffffa869c12cd141e52c9b177433e86a598e0d"
	vecCT       = "1ec9e57c8cbd7fbc7eab23f3e2b0edf712b9c0e8579280bc461c86fcc3a5a026bcf3453368a8f5b23486dccc"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWorkedVector(t *testing.T) {
	priv, err := kem().NewPrivateKey(unhex(t, vecPrivate))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	if hex.EncodeToString(pub) != vecPublic || KID(pub) != vecKID {
		t.Fatalf("public key or kid changed: %x %s", pub, KID(pub))
	}
	info, _ := Info(vecConnID, vecIssuer)
	aad, _ := AAD(vecJTI, vecLogin)
	if hex.EncodeToString(info) != vecInfo || hex.EncodeToString(aad) != vecAAD {
		t.Fatalf("info/aad layout changed:\n%x\n%x", info, aad)
	}
	pt, err := open(priv, unhex(t, vecEnc), unhex(t, vecCT), info, aad)
	if err != nil {
		t.Fatalf("vector does not open: %v", err)
	}
	if string(pt) != vecPassword {
		t.Fatalf("plaintext = %q", pt)
	}
	// The same ciphertext with any other context fails.
	for name, ctx := range map[string][2][]byte{
		"other jti":       {info, must(AAD("other-jti", vecLogin))},
		"other login":     {info, must(AAD(vecJTI, "bob@corp.example"))},
		"login case":      {info, must(AAD(vecJTI, "Ada@corp.example"))},
		"other connector": {must(Info("conn_other", vecIssuer)), aad},
		"other issuer":    {must(Info(vecConnID, "https://evil.verifyx.example")), aad},
	} {
		if _, err := open(priv, unhex(t, vecEnc), unhex(t, vecCT), ctx[0], ctx[1]); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("%s: opened with the wrong context (%v)", name, err)
		}
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestFieldEncodingIsUnambiguous(t *testing.T) {
	a, _ := AAD("ab", "c")
	b, _ := AAD("a", "bc")
	if bytes.Equal(a, b) {
		t.Fatal("length prefixes do not separate fields")
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func ringAt(t *testing.T) (*Ring, string, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), FileName)
	r, err := LoadOrCreate(path, Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	return r, path, c
}

func seal(t *testing.T, k PublicKey, jti, login, pw string) ([]byte, []byte, []byte, []byte) {
	t.Helper()
	info := must(Info("conn_abc", "https://acme.example"))
	aad := must(AAD(jti, login))
	enc, ct, err := Seal(k.Public, info, aad, []byte(pw))
	if err != nil {
		t.Fatal(err)
	}
	return enc, ct, info, aad
}

func TestRoundTripAndRejections(t *testing.T) {
	r, _, _ := ringAt(t)
	k := r.Current()
	if len(k.Public) != 32 || k.KID != KID(k.Public) {
		t.Fatalf("key = %+v", k)
	}
	enc, ct, info, aad := seal(t, k, "jti-1", "ada", "s3cret!")
	pt, err := r.Open(k.KID, enc, ct, info, aad)
	if err != nil || string(pt) != "s3cret!" {
		t.Fatalf("round trip: %q %v", pt, err)
	}
	if _, err := r.Open("not-a-kid", enc, ct, info, aad); !errors.Is(err, ErrUnknownKID) {
		t.Fatalf("wrong kid: %v", err)
	}
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 1
	if _, err := r.Open(k.KID, enc, tampered, info, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered ct: %v", err)
	}
	badEnc := append([]byte(nil), enc...)
	badEnc[5] ^= 1
	if _, err := r.Open(k.KID, badEnc, ct, info, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered enc: %v", err)
	}
	if _, err := r.Open(k.KID, enc, ct, info, must(AAD("jti-2", "ada"))); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other jti: %v", err)
	}
	if _, err := r.Open(k.KID, enc, ct, info, must(AAD("jti-1", "bob"))); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other login: %v", err)
	}
	if _, err := r.Open(k.KID, enc, ct, must(Info("conn_other", "https://acme.example")), aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other connector: %v", err)
	}
	if _, err := r.Open(k.KID, enc, ct, must(Info("conn_abc", "https://other.example")), aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other issuer: %v", err)
	}
	// Empty and oversized plaintexts never come out.
	for _, pw := range []string{"", strings.Repeat("x", MaxPasswordBytes+1)} {
		enc, ct, info, aad := seal(t, k, "j", "l", pw)
		if _, err := r.Open(k.KID, enc, ct, info, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("plaintext of %d bytes accepted", len(pw))
		}
	}
}

func TestSuiteOK(t *testing.T) {
	if !SuiteOK(0x20, 1, 3) {
		t.Fatal("fixed suite refused")
	}
	for _, s := range [][3]uint16{{0x10, 1, 3}, {0x20, 2, 3}, {0x20, 1, 1}, {0x20, 1, 2}, {0x20, 1, 0xffff}, {0x41, 1, 3}} {
		if SuiteOK(s[0], s[1], s[2]) {
			t.Fatalf("suite %v accepted", s)
		}
	}
}

func TestPersistenceAndPermissions(t *testing.T) {
	r, path, c := ringAt(t)
	k := r.Current()
	again, err := Load(path, Options{Now: c.now})
	if err != nil || again.Current().KID != k.KID || !again.Current().CreatedAt.Equal(k.CreatedAt) {
		t.Fatalf("reload: %+v %v", again, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o", fi.Mode().Perm())
		}
		_ = os.Chmod(path, 0o644)
		if _, err := Load(path, Options{Now: c.now}); err == nil {
			t.Fatal("group/world-readable key file accepted")
		}
		_ = os.Chmod(path, 0o600)
	}
	if _, err := Load(filepath.Join(t.TempDir(), FileName), Options{}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("missing file: %v", err)
	}
	if exists, err := Stat(path); !exists || err != nil {
		t.Fatalf("Stat: %v %v", exists, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "public") {
		t.Fatal("file should hold only private keys and times")
	}
}

func TestRotationGracePeriod(t *testing.T) {
	r, path, c := ringAt(t)
	old := r.Current()
	encOld, ctOld, info, aad := seal(t, old, "jti-old", "ada", "pw-old")

	c.t = c.t.Add(time.Hour)
	rotated, err := Rotate(path, Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	keys := rotated.Keys()
	if len(keys) != 2 || keys[0].KID == old.KID || keys[1].KID != old.KID || keys[1].NotAfter == nil ||
		!keys[1].NotAfter.Equal(c.t.Add(DefaultPreviousKeyGrace)) || keys[0].NotAfter != nil {
		t.Fatalf("keys after rotate = %+v", keys)
	}
	// Inside the grace period the previous key opens.
	if pt, err := rotated.Open(old.KID, encOld, ctOld, info, aad); err != nil || string(pt) != "pw-old" {
		t.Fatalf("previous key in grace: %v", err)
	}
	// The running agent's ring (r) picks up the rotation from the file on an
	// unknown kid.
	c.t = c.t.Add(10 * time.Second)
	encNew, ctNew, info2, aad2 := seal(t, keys[0], "jti-new", "ada", "pw-new")
	if pt, err := r.Open(keys[0].KID, encNew, ctNew, info2, aad2); err != nil || string(pt) != "pw-new" {
		t.Fatalf("running ring did not reload the rotated key: %v", err)
	}
	// After the grace period the previous key is refused and removed.
	c.t = c.t.Add(DefaultPreviousKeyGrace)
	if _, err := rotated.Open(old.KID, encOld, ctOld, info, aad); !errors.Is(err, ErrUnknownKID) {
		t.Fatalf("previous key after grace: %v", err)
	}
	if err := rotated.Refresh(); err != nil {
		t.Fatal(err)
	}
	if len(rotated.Keys()) != 1 {
		t.Fatalf("expired key still published: %+v", rotated.Keys())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "previous") {
		t.Fatal("expired previous key still on disk")
	}
}

// TestLoadOrCreateConcurrentFirstStarts: starts racing on a missing key file
// all end up with the key the file holds, so no start publishes or opens
// passwords with a key that is not on disk.
func TestLoadOrCreateConcurrentFirstStarts(t *testing.T) {
	for round := range 20 {
		path := filepath.Join(t.TempDir(), FileName)
		const n = 8
		kids := make([]string, n)
		errs := make([]error, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				r, err := LoadOrCreate(path, Options{})
				errs[i] = err
				if err == nil {
					kids[i] = r.Current().KID
				}
			})
		}
		close(start)
		wg.Wait()
		stored, err := Load(path, Options{})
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
