package credkey

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
)

// FileName is the key file's name in the agent's state directory.
const FileName = "bridge-hpke.key"

// DefaultPreviousKeyGrace is how long a rotated-out key still opens
// passwords, so requests encrypted during the rollout of a new key succeed.
const DefaultPreviousKeyGrace = 24 * time.Hour

// reloadEvery bounds how often an unknown kid makes the ring re-read its
// file (a rotation by "bridge key rotate" in another process).
const reloadEvery = 5 * time.Second

const maxKeyFileBytes = 16 << 10

// keyFile is the on-disk form. Only private keys and times are stored; the
// public key and kid are derived.
type keyFile struct {
	Version  int        `json:"version"`
	Suite    suiteIDs   `json:"suite"`
	Current  storedKey  `json:"current"`
	Previous *storedKey `json:"previous,omitempty"`
}

type suiteIDs struct {
	KEM  uint16 `json:"kem"`
	KDF  uint16 `json:"kdf"`
	AEAD uint16 `json:"aead"`
}

type storedKey struct {
	PrivateKey string     `json:"private_key"`
	CreatedAt  time.Time  `json:"created_at"`
	RetiredAt  *time.Time `json:"retired_at,omitempty"`
}

type entry struct {
	priv      hpke.PrivateKey
	public    []byte
	kid       string
	createdAt time.Time
	retiredAt *time.Time
}

// PublicKey is one published key.
type PublicKey struct {
	KID       string
	Public    []byte // raw 32-byte X25519 public key
	CreatedAt time.Time
	// NotAfter is when a rotated-out key stops opening passwords; nil for
	// the current key.
	NotAfter *time.Time
}

// Ring is the bridge's HPKE key pair (and, during the grace period, the
// previous one), backed by an owner-only file. Safe for concurrent use.
type Ring struct {
	path  string
	grace time.Duration
	now   func() time.Time

	mu         sync.Mutex
	cur        *entry
	prev       *entry
	fileStamp  string
	lastReload time.Time
}

// Options configures a Ring.
type Options struct {
	// Grace is DefaultPreviousKeyGrace when zero.
	Grace time.Duration
	// Now overrides the clock (tests).
	Now func() time.Time
}

func (o Options) fill() Options {
	if o.Grace <= 0 {
		o.Grace = DefaultPreviousKeyGrace
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// ErrNoKey is returned by Load when the key file does not exist.
var ErrNoKey = errors.New("credkey: no bridge key yet (it is created when the bridge first starts, or by \"bridge key rotate\")")

// LoadOrCreate loads the key file at path, creating a new key pair when it
// does not exist. The file is created exclusively (localfile.CreateOwnerOnly):
// when another start creates it first, that key is loaded and used, so
// concurrent first starts end up with the one key the file holds.
func LoadOrCreate(path string, o Options) (*Ring, error) {
	r, err := Load(path, o)
	if !errors.Is(err, ErrNoKey) {
		return r, err
	}
	r, err = create(path, o.fill(), nil, localfile.CreateOwnerOnly)
	if errors.Is(err, fs.ErrExist) {
		return Load(path, o)
	}
	return r, err
}

// Load loads the key file at path. A previous key past its grace period is
// dropped and the file rewritten without it.
func Load(path string, o Options) (*Ring, error) {
	o = o.fill()
	r := &Ring{path: path, grace: o.Grace, now: o.Now}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Rotate makes a new current key; the old current key becomes the previous
// key for the grace period (replacing any older previous key).
func Rotate(path string, o Options) (*Ring, error) {
	o = o.fill()
	old, err := Load(path, o)
	if err != nil && !errors.Is(err, ErrNoKey) {
		return nil, err
	}
	var prev *entry
	if old != nil {
		prev = old.cur
		at := o.Now().UTC()
		prev.retiredAt = &at
	}
	// Rotation replaces the file on purpose.
	return create(path, o, prev, localfile.WriteOwnerOnly)
}

// Stat reports whether the key file exists and is owner-only, without
// reading it (for diagnostics that must not hold the key).
func Stat(path string) (exists bool, err error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return true, checkOwnerOnly(path)
}

// checkOwnerOnly refuses a key file that anyone but its owner can read or
// change: mode 0600 on Unix; on Windows a DACL granting access only to
// SYSTEM, Administrators, the owner and the agent's account (package
// localfile). A file that is too open is refused, not repaired: the key
// may already have been read, so the operator restricts the file (the
// error names the command) and should rotate the key.
func checkOwnerOnly(path string) error {
	if err := localfile.CheckOwnerOnly(path); err != nil {
		return fmt.Errorf("credkey: %w", err)
	}
	return nil
}

// create makes a new current key and stores the ring with put
// (localfile.CreateOwnerOnly or localfile.WriteOwnerOnly).
func create(path string, o Options, prev *entry, put func(string, []byte) error) (*Ring, error) {
	priv, err := kem().GenerateKey()
	if err != nil {
		return nil, err
	}
	cur, err := newEntry(priv, o.Now().UTC(), nil)
	if err != nil {
		return nil, err
	}
	r := &Ring{path: path, grace: o.Grace, now: o.Now, cur: cur, prev: prev}
	if err := r.store(put); err != nil {
		return nil, err
	}
	return r, nil
}

func newEntry(priv hpke.PrivateKey, created time.Time, retired *time.Time) (*entry, error) {
	pub := priv.PublicKey().Bytes()
	return &entry{priv: priv, public: pub, kid: KID(pub), createdAt: created, retiredAt: retired}, nil
}

func encodeKey(e *entry) (storedKey, error) {
	raw, err := e.priv.Bytes()
	if err != nil {
		return storedKey{}, err
	}
	defer clear(raw)
	return storedKey{PrivateKey: base64.RawURLEncoding.EncodeToString(raw), CreatedAt: e.createdAt, RetiredAt: e.retiredAt}, nil
}

func decodeKey(s storedKey) (*entry, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s.PrivateKey)
	if err != nil {
		return nil, errors.New("credkey: key file holds a malformed private key")
	}
	defer clear(raw)
	priv, err := kem().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("credkey: key file holds an invalid private key")
	}
	return newEntry(priv, s.CreatedAt, s.RetiredAt)
}

// write replaces the key file with the ring.
func (r *Ring) write() error { return r.store(localfile.WriteOwnerOnly) }

func (r *Ring) store(put func(string, []byte) error) error {
	cur, err := encodeKey(r.cur)
	if err != nil {
		return err
	}
	f := keyFile{Version: 1, Suite: suiteIDs{KEMID, KDFID, AEADID}, Current: cur}
	if r.prev != nil {
		p, err := encodeKey(r.prev)
		if err != nil {
			return err
		}
		f.Previous = &p
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	defer clear(data)
	if err := put(r.path, data); err != nil {
		return err
	}
	r.fileStamp = stamp(data)
	return nil
}

func stamp(data []byte) string { return KID(data) }

// reload reads the key file. The caller holds r.mu (or owns r exclusively).
func (r *Ring) reload() error {
	_, err := os.Stat(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoKey
	}
	if err != nil {
		return fmt.Errorf("credkey: %w", err)
	}
	if err := checkOwnerOnly(r.path); err != nil {
		return err
	}
	fh, err := localfile.OpenRead(r.path)
	if err != nil {
		return fmt.Errorf("credkey: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(fh, maxKeyFileBytes+1))
	_ = fh.Close()
	if err != nil {
		return fmt.Errorf("credkey: %w", err)
	}
	defer clear(data)
	if len(data) > maxKeyFileBytes {
		return errors.New("credkey: key file too large")
	}
	r.lastReload = r.now()
	if s := stamp(data); s == r.fileStamp && r.cur != nil {
		return r.prune()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f keyFile
	if err := dec.Decode(&f); err != nil {
		return errors.New("credkey: key file is not valid")
	}
	if f.Version != 1 || !SuiteOK(f.Suite.KEM, f.Suite.KDF, f.Suite.AEAD) {
		return errors.New("credkey: key file has an unsupported version or suite")
	}
	cur, err := decodeKey(f.Current)
	if err != nil {
		return err
	}
	var prev *entry
	if f.Previous != nil {
		if f.Previous.RetiredAt == nil {
			return errors.New("credkey: previous key has no retired_at")
		}
		if prev, err = decodeKey(*f.Previous); err != nil {
			return err
		}
	}
	r.cur, r.prev = cur, prev
	r.fileStamp = stamp(data)
	return r.prune()
}

// prune drops a previous key past its grace period and rewrites the file.
func (r *Ring) prune() error {
	if r.prev == nil || r.prev.retiredAt == nil || r.now().Before(r.prev.retiredAt.Add(r.grace)) {
		return nil
	}
	r.prev = nil
	return r.write()
}

// Refresh re-reads the key file if it changed (for example after "bridge
// key rotate" in another process) and drops an expired previous key.
func (r *Ring) Refresh() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reload()
}

// Open decrypts a password encrypted to the key named kid. A previous key
// opens only within its grace period. An unknown kid re-reads the key file
// at most once every few seconds before failing.
func (r *Ring) Open(kid string, enc, ct, info, aad []byte) ([]byte, error) {
	r.mu.Lock()
	e := r.lookup(kid)
	if e == nil && r.now().Sub(r.lastReload) >= reloadEvery {
		if err := r.reload(); err == nil {
			e = r.lookup(kid)
		}
	}
	r.mu.Unlock()
	if e == nil {
		return nil, ErrUnknownKID
	}
	return open(e.priv, enc, ct, info, aad)
}

func (r *Ring) lookup(kid string) *entry {
	if r.cur != nil && r.cur.kid == kid {
		return r.cur
	}
	if r.prev != nil && r.prev.kid == kid && r.prev.retiredAt != nil && r.now().Before(r.prev.retiredAt.Add(r.grace)) {
		return r.prev
	}
	return nil
}

// Keys returns the current key and, within its grace period, the previous
// key: what the heartbeat publishes (at most two entries).
func (r *Ring) Keys() []PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []PublicKey{{KID: r.cur.kid, Public: append([]byte(nil), r.cur.public...), CreatedAt: r.cur.createdAt}}
	if p := r.prev; p != nil && p.retiredAt != nil && r.now().Before(p.retiredAt.Add(r.grace)) {
		na := p.retiredAt.Add(r.grace)
		out = append(out, PublicKey{KID: p.kid, Public: append([]byte(nil), p.public...), CreatedAt: p.createdAt, NotAfter: &na})
	}
	return out
}

// Current returns the current key.
func (r *Ring) Current() PublicKey { return r.Keys()[0] }

// Grace is the previous key's grace period.
func (r *Ring) Grace() time.Duration { return r.grace }
