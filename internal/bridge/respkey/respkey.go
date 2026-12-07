// Package respkey signs the directory bridge's responses, so the VerifyX
// tenant Worker can tell an answer of this agent from one forged or altered
// on the tunnel path. The format, the payload and the worked vector are the
// contract in package bridge's documentation ("Response signatures"); this
// package holds the key pair and produces the signature with go-jose.
//
// # Key
//
// ES256: ECDSA over P-256 with SHA-256 (RFC 7518 section 3.4). The key id is
// the RFC 7638 JWK thumbprint (SHA-256, base64url without padding) of the
// public key's {"crv","kty","x","y"} members.
//
// # Key file
//
// FileName beside the agent's state file holds
//
//	{"version": 1, "alg": "ES256",
//	 "current":  {"private_key": "<base64url 32-byte scalar>", "created_at": "<RFC 3339>"},
//	 "previous": {"private_key": "...", "created_at": "...", "retired_at": "<RFC 3339>"}}
//
// (previous only during its grace period). Only private keys and times are
// stored; public keys and key ids are derived. It is written only through
// package localfile (CreateOwnerOnly for the first key, WriteOwnerOnly for a
// rotation), refused on load when anyone but its owner can use it
// (localfile.CheckOwnerOnly; never repaired), never logged and never read
// by the support bundle (diagnostics only stat it).
//
// # Rotation
//
// Rotate makes a new current key; the old one stays published (Keys) with
// NotAfter = retirement + grace. A running agent keeps signing with the old
// key until the control plane confirms the new kid (Confirm, from the
// heartbeat answer), then signs with the new key only. Past NotAfter it
// is dropped from the file. A running agent picks a rotation up on Refresh
// (every heartbeat).
package respkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
)

// FileName is the key file's name in the agent's state directory.
const FileName = "bridge-response.key"

// Header is the HTTP response header that carries the signature.
const Header = "VerifyX-Bridge-Signature"

// Type is the JWS protected header's typ.
const Type = "verifyx-bridge-response+jws"

// Algorithm is the only signature algorithm (JWS alg).
const Algorithm = "ES256"

// Curve is the key's curve name (JWK crv).
const Curve = "P-256"

// DefaultPreviousKeyGrace is how long a rotated-out key stays published.
const DefaultPreviousKeyGrace = 24 * time.Hour

const (
	coordSize       = 32
	maxKeyFileBytes = 16 << 10
)

// ErrNoKey is returned by Load when the key file does not exist.
var ErrNoKey = errors.New("respkey: no response-signing key yet (it is created when the bridge first starts, or by \"bridge key rotate\")")

// Payload is the signed JWS payload.
type Payload struct {
	JTI        string `json:"jti"`
	Status     int    `json:"status"`
	BodySHA256 string `json:"body_sha256"`
	IAT        int64  `json:"iat"`
}

// BodySHA256 returns base64url (no padding) of SHA-256 over body.
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// PublicKey is one published response-signing key.
type PublicKey struct {
	KID string
	// X and Y are the 32-byte big-endian affine coordinates.
	X, Y      []byte
	CreatedAt time.Time
	// NotAfter is when a rotated-out key stops being published; nil for the
	// current key.
	NotAfter *time.Time
}

// ECDSA returns the key as an *ecdsa.PublicKey.
func (k PublicKey) ECDSA() (*ecdsa.PublicKey, error) {
	if len(k.X) != coordSize || len(k.Y) != coordSize {
		return nil, errors.New("respkey: coordinates must be 32 bytes")
	}
	pt := append(append([]byte{4}, k.X...), k.Y...)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
}

// KID returns the RFC 7638 thumbprint of a P-256 public key.
func KID(pub *ecdsa.PublicKey) (string, error) {
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

type keyFile struct {
	Version  int        `json:"version"`
	Alg      string     `json:"alg"`
	Current  storedKey  `json:"current"`
	Previous *storedKey `json:"previous,omitempty"`
}

type storedKey struct {
	PrivateKey string     `json:"private_key"`
	CreatedAt  time.Time  `json:"created_at"`
	RetiredAt  *time.Time `json:"retired_at,omitempty"`
}

type entry struct {
	priv      *ecdsa.PrivateKey
	x, y      []byte
	kid       string
	signer    jose.Signer
	createdAt time.Time
	retiredAt *time.Time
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

// Ring is the bridge's response-signing key (and, during the grace period,
// the previous one, published but never used), backed by an owner-only
// file. Safe for concurrent use.
type Ring struct {
	path  string
	grace time.Duration
	now   func() time.Time

	mu        sync.Mutex
	cur       *entry
	prev      *entry
	fileStamp string
	// confirmed holds the kids the control plane accepted in a heartbeat
	// (Confirm); in memory only, so a restart confirms again with its first
	// heartbeat.
	confirmed map[string]bool
}

// LoadOrCreate loads the key file at path, creating a new key pair when it
// does not exist. The file is created exclusively (localfile.CreateOwnerOnly):
// when another start creates it first, that key is loaded and used.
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

func checkOwnerOnly(path string) error {
	if err := localfile.CheckOwnerOnly(path); err != nil {
		return fmt.Errorf("respkey: %w", err)
	}
	return nil
}

func create(path string, o Options, prev *entry, put func(string, []byte) error) (*Ring, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

// newEntry derives the public facts and the go-jose signer of a key.
func newEntry(priv *ecdsa.PrivateKey, created time.Time, retired *time.Time) (*entry, error) {
	pt, err := priv.PublicKey.Bytes()
	if err != nil || len(pt) != 1+2*coordSize {
		return nil, errors.New("respkey: not a P-256 key")
	}
	kid, err := KID(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv},
		(&jose.SignerOptions{}).WithType(Type).WithHeader("kid", kid))
	if err != nil {
		return nil, err
	}
	return &entry{priv: priv, x: pt[1 : 1+coordSize], y: pt[1+coordSize:], kid: kid, signer: signer, createdAt: created, retiredAt: retired}, nil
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
	if err != nil || len(raw) != coordSize {
		return nil, errors.New("respkey: key file holds a malformed private key")
	}
	defer clear(raw)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, errors.New("respkey: key file holds an invalid private key")
	}
	return newEntry(priv, s.CreatedAt, s.RetiredAt)
}

func (r *Ring) write() error { return r.store(localfile.WriteOwnerOnly) }

func (r *Ring) store(put func(string, []byte) error) error {
	cur, err := encodeKey(r.cur)
	if err != nil {
		return err
	}
	f := keyFile{Version: 1, Alg: Algorithm, Current: cur}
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
	r.fileStamp = BodySHA256(data)
	return nil
}

// reload reads the key file. The caller holds r.mu (or owns r exclusively).
func (r *Ring) reload() error {
	_, err := os.Stat(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoKey
	}
	if err != nil {
		return fmt.Errorf("respkey: %w", err)
	}
	if err := checkOwnerOnly(r.path); err != nil {
		return err
	}
	fh, err := localfile.OpenRead(r.path)
	if err != nil {
		return fmt.Errorf("respkey: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(fh, maxKeyFileBytes+1))
	_ = fh.Close()
	if err != nil {
		return fmt.Errorf("respkey: %w", err)
	}
	defer clear(data)
	if len(data) > maxKeyFileBytes {
		return errors.New("respkey: key file too large")
	}
	if s := BodySHA256(data); s == r.fileStamp && r.cur != nil {
		return r.prune()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f keyFile
	if err := dec.Decode(&f); err != nil {
		return errors.New("respkey: key file is not valid")
	}
	if f.Version != 1 || f.Alg != Algorithm {
		return errors.New("respkey: key file has an unsupported version or algorithm")
	}
	cur, err := decodeKey(f.Current)
	if err != nil {
		return err
	}
	var prev *entry
	if f.Previous != nil {
		if f.Previous.RetiredAt == nil {
			return errors.New("respkey: previous key has no retired_at")
		}
		if prev, err = decodeKey(*f.Previous); err != nil {
			return err
		}
	}
	r.cur, r.prev = cur, prev
	r.fileStamp = BodySHA256(data)
	for kid := range r.confirmed {
		if kid != cur.kid && (prev == nil || kid != prev.kid) {
			delete(r.confirmed, kid)
		}
	}
	return r.prune()
}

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

// Confirm records that the control plane accepted a heartbeat carrying
// these kids (bridge_response_keys "stored" or "unchanged"), so it can
// verify responses signed with them.
func (r *Ring) Confirm(kids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.confirmed == nil {
		r.confirmed = make(map[string]bool, 2)
	}
	for _, k := range kids {
		r.confirmed[k] = true
	}
}

// signer picks the key that signs (the caller holds r.mu): the current key
// once the control plane confirmed it; until then the previous key, if it
// is within its grace period and confirmed (so after "bridge key rotate"
// the old key keeps signing until the new kid is confirmed); and the
// current key when no key is confirmed at all (a first start, or the time
// before the first heartbeat after a restart).
func (r *Ring) signer() *entry {
	if r.confirmed[r.cur.kid] {
		return r.cur
	}
	if p := r.prev; p != nil && p.retiredAt != nil && r.now().Before(p.retiredAt.Add(r.grace)) && r.confirmed[p.kid] {
		return p
	}
	return r.cur
}

// SigningKID returns the kid Sign uses now.
func (r *Ring) SigningKID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signer().kid
}

// Sign returns the compact JWS for one response: the request token's jti,
// the HTTP status and the exact body bytes, signed with the key signer
// picks.
func (r *Ring) Sign(jti string, status int, body []byte) (string, error) {
	r.mu.Lock()
	e := r.signer()
	r.mu.Unlock()
	return sign(e.signer, Payload{JTI: jti, Status: status, BodySHA256: BodySHA256(body), IAT: r.now().Unix()})
}

func sign(s jose.Signer, p Payload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	obj, err := s.Sign(b)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// Keys returns the current key and, within its grace period, the previous
// key: what the heartbeat publishes (at most two entries).
func (r *Ring) Keys() []PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	pub := func(e *entry) PublicKey {
		return PublicKey{KID: e.kid, X: bytes.Clone(e.x), Y: bytes.Clone(e.y), CreatedAt: e.createdAt}
	}
	out := []PublicKey{pub(r.cur)}
	if p := r.prev; p != nil && p.retiredAt != nil && r.now().Before(p.retiredAt.Add(r.grace)) {
		k := pub(p)
		na := p.retiredAt.Add(r.grace)
		k.NotAfter = &na
		out = append(out, k)
	}
	return out
}

// Current returns the current key.
func (r *Ring) Current() PublicKey { return r.Keys()[0] }
