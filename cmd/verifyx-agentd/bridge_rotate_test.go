package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
)

// rotateFixture creates both bridge keys an hour before the clock that
// "bridge key rotate" sees, and returns the state path and the key paths.
func rotateFixture(t *testing.T) (state, hpkePath, respPath string) {
	t.Helper()
	state = filepath.Join(t.TempDir(), "state.json")
	hpkePath = filepath.Join(filepath.Dir(state), credkey.FileName)
	respPath = filepath.Join(filepath.Dir(state), respkey.FileName)
	t0 := time.Now().Add(-time.Hour)
	at := func() time.Time { return t0 }
	if _, err := credkey.LoadOrCreate(hpkePath, credkey.Options{Now: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := respkey.LoadOrCreate(respPath, respkey.Options{Now: at}); err != nil {
		t.Fatal(err)
	}
	return state, hpkePath, respPath
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hpkeKIDs(t *testing.T, path string) []string {
	t.Helper()
	r, err := credkey.Load(path, credkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range r.Keys() {
		out = append(out, k.KID)
	}
	return out
}

// A response key the command refuses (too open, or not a key file) is
// found before either key is written: neither key rotates.
func TestBridgeKeyRotateRefusedResponseKeyRotatesNothing(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, path string){
		"too open": makeKeyFileTooOpen,
		"malformed": func(t *testing.T, path string) {
			if err := localfile.WriteOwnerOnly(path, []byte(`{"version":1,"alg":"ES256","current":{"private_key":"AAAA"}}`)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			state, hpkePath, respPath := rotateFixture(t)
			spoil(t, respPath)
			hpkeBefore, respBefore := readFile(t, hpkePath), readFile(t, respPath)
			var out bytes.Buffer
			err := cmdBridge([]string{"key", "rotate", "--state", state}, &out)
			if err == nil || !strings.Contains(err.Error(), "nothing was rotated") || !strings.Contains(err.Error(), "respkey:") {
				t.Fatalf("rotate = %v", err)
			}
			if !bytes.Equal(readFile(t, hpkePath), hpkeBefore) || !bytes.Equal(readFile(t, respPath), respBefore) {
				t.Fatal("a key file changed")
			}
		})
	}
}

// A refused HPKE key likewise leaves the response key as it was.
func TestBridgeKeyRotateRefusedHPKEKeyRotatesNothing(t *testing.T) {
	state, hpkePath, respPath := rotateFixture(t)
	makeKeyFileTooOpen(t, hpkePath)
	respBefore := readFile(t, respPath)
	err := cmdBridge([]string{"key", "rotate", "--state", state}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "nothing was rotated") {
		t.Fatalf("rotate = %v", err)
	}
	if !bytes.Equal(readFile(t, respPath), respBefore) {
		t.Fatal("the response key changed")
	}
}

// The happy path rotates both keys, and a second rotation rotates both
// again (a complete rotation is never mistaken for an unfinished one).
func TestBridgeKeyRotateRotatesBoth(t *testing.T) {
	state, hpkePath, respPath := rotateFixture(t)
	hpke0 := hpkeKIDs(t, hpkePath)[0]
	resp0, err := respkey.Load(respPath, respkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		var out bytes.Buffer
		if err := cmdBridge([]string{"key", "rotate", "--state", state}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "rotated the bridge's password-encryption key and response-signing key") {
			t.Fatalf("rotate %d output:\n%s", i, out.String())
		}
		kids := hpkeKIDs(t, hpkePath)
		resp, err := respkey.Load(respPath, respkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		rk := resp.Keys()
		if len(kids) != 2 || kids[0] == hpke0 || kids[1] != hpke0 || len(rk) != 2 || rk[1].KID != resp0.Keys()[0].KID {
			t.Fatalf("rotate %d: hpke %v, response %+v", i, kids, rk)
		}
		hpke0, resp0 = kids[0], resp
	}
}

// When the response key cannot be written after the HPKE key was, the
// error says which key rotated, and the next run rotates only the
// response key: the HPKE key's previous key is kept for its grace period.
func TestBridgeKeyRotateRetryAfterPartialFailure(t *testing.T) {
	state, hpkePath, respPath := rotateFixture(t)
	orig := hpkeKIDs(t, hpkePath)[0]
	respBefore := readFile(t, respPath)
	rotateResponseKeyFn = func(string, respkey.Options) (*respkey.Ring, error) {
		return nil, errors.New("disk full")
	}
	t.Cleanup(func() { rotateResponseKeyFn = respkey.Rotate })

	err := cmdBridge([]string{"key", "rotate", "--state", state}, &bytes.Buffer{})
	afterFail := hpkeKIDs(t, hpkePath)
	if err == nil || !strings.Contains(err.Error(), "the password-encryption key was rotated (current kid "+afterFail[0]+")") ||
		!strings.Contains(err.Error(), "the response-signing key was not") || !strings.Contains(err.Error(), "disk full") ||
		!strings.Contains(err.Error(), "rotates only the response-signing key") {
		t.Fatalf("rotate = %v", err)
	}
	if len(afterFail) != 2 || afterFail[1] != orig || !bytes.Equal(readFile(t, respPath), respBefore) {
		t.Fatalf("after failure: hpke %v", afterFail)
	}

	rotateResponseKeyFn = respkey.Rotate
	var out bytes.Buffer
	if err := cmdBridge([]string{"key", "rotate", "--state", state}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "rotated only the response-signing key") {
		t.Fatalf("retry output:\n%s", out.String())
	}
	if kids := hpkeKIDs(t, hpkePath); len(kids) != 2 || kids[0] != afterFail[0] || kids[1] != orig {
		t.Fatalf("retry rotated the HPKE key again: %v, want [%s %s]", kids, afterFail[0], orig)
	}
	resp, err := respkey.Load(respPath, respkey.Options{})
	if err != nil || len(resp.Keys()) != 2 {
		t.Fatalf("response key not rotated: %v", err)
	}

	// The rotation is complete now: the next run rotates both keys again.
	out.Reset()
	if err := cmdBridge([]string{"key", "rotate", "--state", state}, &out); err != nil ||
		!strings.Contains(out.String(), "rotated the bridge's password-encryption key and response-signing key") {
		t.Fatalf("third rotate = %v\n%s", err, out.String())
	}
	if kids := hpkeKIDs(t, hpkePath); kids[0] == afterFail[0] || kids[1] != afterFail[0] {
		t.Fatalf("third rotate: hpke %v", kids)
	}
}
