// Package accountref derives the opaque account reference ("account_ref")
// that POST /v1/verify-credentials returns when the bridge found the
// account but the check did not succeed, so VerifyX can count failures per
// account rather than per typed spelling (UPN, sAMAccountName, mail) of it.
//
// # Derivation (byte-for-byte)
//
//	account_ref = base64url_nopad(HMAC-SHA256(key, Label || 0x00 || id))
//
//	Label = "verifyx-agentd account_ref v1"
//
// key is the 32-byte secret in FileName beside the agent's state file. id
// is the account's immutable identifier in canonical form: on Active
// Directory objectGUID rendered as a lower-case UUID
// (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, the same form as object_guid); on
// any other directory entryUUID (RFC 4530), which must already be a UUID in
// that form apart from letter case and is lower-cased. When the id cannot
// be read or is not a UUID, there is no reference (Canonical returns "").
//
// The reference is stable for one agent's key: it changes only if the key
// file is deleted (a new key is then generated on first use), and two agents
// with different keys give different references for one account. It reveals
// nothing about the id without the key.
//
// # Key file
//
// FileName holds {"version":1,"key":"<base64url 32 bytes>","created_at":...}.
// It is written only through package localfile (owner-only, atomic) and
// refused on load when anyone but its owner can use it (localfile
// CheckOwnerOnly); a loader never repairs it. It is never logged and never
// read by the support bundle (diagnostics only stat it).
//
// # Worked vector
//
// key = the 32 bytes 0x00, 0x01, ..., 0x1f (hex 000102...1e1f) and id =
// "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1" (objectGUID bytes all 0xa1) give
//
//	account_ref = "Ba2bK7s6zE_SmmQTUMlrSLtRZatMscwsmuO8do0VSfY"
//
// (TestWorkedVector; also reproducible with
// "openssl dgst -sha256 -mac HMAC -macopt hexkey:<key hex> -binary").
package accountref

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
)

// FileName is the key file's name in the agent's state directory.
const FileName = "bridge-account-ref.key"

// Label is the HMAC input's domain-separation prefix.
const Label = "verifyx-agentd account_ref v1"

// KeySize is the key's length in bytes.
const KeySize = 32

const maxKeyFileBytes = 4 << 10

// ErrNoKey is returned by Load when the key file does not exist.
var ErrNoKey = errors.New("accountref: no account reference key yet (it is created when the bridge first starts)")

// Key is the account reference key. Safe for concurrent use (immutable).
type Key struct {
	k [KeySize]byte
}

type keyFile struct {
	Version   int       `json:"version"`
	Key       string    `json:"key"`
	CreatedAt time.Time `json:"created_at"`
}

// New returns a Key with the given bytes (tests and the worked vector).
func New(k []byte) (*Key, error) {
	if len(k) != KeySize {
		return nil, errors.New("accountref: key must be 32 bytes")
	}
	var key Key
	copy(key.k[:], k)
	return &key, nil
}

// Ref returns the reference for a canonical id, or "" when id is "".
func (k *Key) Ref(id string) string {
	if k == nil || id == "" {
		return ""
	}
	m := hmac.New(sha256.New, k.k[:])
	m.Write([]byte(Label))
	m.Write([]byte{0})
	m.Write([]byte(id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Canonical returns s lower-cased when it is a UUID in the 8-4-4-4-12
// hexadecimal form, otherwise "".
func Canonical(s string) string {
	if len(s) != 36 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return ""
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return ""
			}
		}
	}
	return strings.ToLower(s)
}

// LoadOrCreate loads the key file at path, creating a new random key when
// it does not exist. The file is created exclusively (localfile.CreateOwnerOnly):
// when another start creates it first, that key is loaded and used, so
// concurrent first starts end up with the one key the file holds.
func LoadOrCreate(path string) (*Key, error) {
	k, err := Load(path)
	if !errors.Is(err, ErrNoKey) {
		return k, err
	}
	var raw [KeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	defer clear(raw[:])
	data, err := json.MarshalIndent(keyFile{Version: 1, Key: base64.RawURLEncoding.EncodeToString(raw[:]), CreatedAt: time.Now().UTC()}, "", "  ")
	if err != nil {
		return nil, err
	}
	defer clear(data)
	switch err := localfile.CreateOwnerOnly(path, data); {
	case errors.Is(err, fs.ErrExist):
		return Load(path)
	case err != nil:
		return nil, err
	}
	return New(raw[:])
}

// Load loads the key file at path. A file anyone but its owner can use is
// refused, not repaired: the key may already have been read, so the
// operator restricts the file (the error names the command) and should
// delete it so a new key is generated.
func Load(path string) (*Key, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoKey
	} else if err != nil {
		return nil, fmt.Errorf("accountref: %w", err)
	}
	if err := checkOwnerOnly(path); err != nil {
		return nil, err
	}
	fh, err := localfile.OpenRead(path)
	if err != nil {
		return nil, fmt.Errorf("accountref: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(fh, maxKeyFileBytes+1))
	_ = fh.Close()
	if err != nil {
		return nil, fmt.Errorf("accountref: %w", err)
	}
	defer clear(data)
	if len(data) > maxKeyFileBytes {
		return nil, errors.New("accountref: key file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f keyFile
	if err := dec.Decode(&f); err != nil || f.Version != 1 {
		return nil, errors.New("accountref: key file is not valid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(f.Key)
	if err != nil || len(raw) != KeySize {
		return nil, errors.New("accountref: key file holds a malformed key")
	}
	defer clear(raw)
	return New(raw)
}

// Stat reports whether the key file exists and is owner-only, without
// reading it (for diagnostics that must not hold the key).
func Stat(path string) (exists bool, err error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return true, checkOwnerOnly(path)
}

func checkOwnerOnly(path string) error {
	if err := localfile.CheckOwnerOnly(path); err != nil {
		return fmt.Errorf("accountref: %w", err)
	}
	return nil
}
