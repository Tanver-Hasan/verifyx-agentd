// Package credkey protects a user's password on its way from the VerifyX
// tenant Worker to the directory bridge. The Worker encrypts the password to
// the bridge's public key with HPKE (RFC 9180, base mode) from Go's standard
// library crypto/hpke; the bridge opens it with its private key. The tunnel,
// cloudflared and anything else between the two see only ciphertext.
//
// # Suite (fixed; there is no negotiation and no fallback)
//
//	KEM   0x0020  DHKEM(X25519, HKDF-SHA256)
//	KDF   0x0001  HKDF-SHA256
//	AEAD  0x0003  ChaCha20-Poly1305
//	mode  base (mode_base, no PSK, no sender authentication)
//
// ChaCha20-Poly1305 is chosen over AES-256-GCM because it is constant time
// in software on every platform the agent runs on, including arm64 boards
// without AES instructions; both are equally standard in HPKE.
//
// # Key id
//
// kid = base64url (no padding) of SHA-256 over the 32-byte raw X25519
// public key (the KEM's SerializePublicKey output).
//
// # Context binding (byte-for-byte)
//
// Every field is prefixed by its length as a 2-byte big-endian unsigned
// integer; strings are their UTF-8 bytes, exactly as sent, without
// normalisation or trimming.
//
//	info = len16(InfoLabel) || InfoLabel
//	    || len16(connector_id) || connector_id
//	    || len16(issuer) || issuer
//	aad  = len16(AADLabel) || AADLabel
//	    || len16(jti) || jti
//	    || len16(login) || login
//
//	InfoLabel = "verifyx-bridge-password-v1"
//	AADLabel  = "verifyx-bridge-password-aad-v1"
//
// connector_id and issuer are the bridge config's values (the issuer is the
// JWT's iss, byte for byte). jti is the request token's jti; login is the
// request body's "login" member exactly as sent. A ciphertext therefore
// opens only for one connector, one issuer, one request token and one login
// string. The plaintext is the password's UTF-8 bytes, 1 to 1024 bytes.
//
// The sender uses one HPKE context per password: (enc, ctx) =
// SetupBaseS(pkR, info); ct = ctx.Seal(aad, password). enc is 32 bytes.
//
// # Worked vector
//
// See TestWorkedVector (vector_test.go). Recipient private key (raw X25519
// scalar, hex):
//
//	2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80910
//
// with connector_id "conn_example", issuer "https://acme.verifyx.example",
// jti "8f14e45f-ceea-467f-a8a5-5e1d2c3b4a59", login "ada@corp.example" and
// password "correct horse battery staple". The checked-in enc and ct in
// that file open to the password with these inputs and with no others.
package credkey

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

// Suite identifiers (RFC 9180 registry values).
const (
	KEMID  uint16 = 0x0020
	KDFID  uint16 = 0x0001
	AEADID uint16 = 0x0003
)

// Domain-separation labels.
const (
	InfoLabel = "verifyx-bridge-password-v1"
	AADLabel  = "verifyx-bridge-password-aad-v1"
)

// Size limits.
const (
	EncSize           = 32
	MinPasswordBytes  = 1
	MaxPasswordBytes  = 1024
	aeadTagSize       = 16
	MaxCiphertextSize = MaxPasswordBytes + aeadTagSize
)

// Errors from Open. They carry no detail on purpose.
var (
	ErrUnknownKID = errors.New("credkey: unknown key id")
	ErrDecrypt    = errors.New("credkey: decryption failed")
)

func kem() hpke.KEM       { return hpke.DHKEM(ecdh.X25519()) }
func kdf() hpke.KDF       { return hpke.HKDFSHA256() }
func aead() hpke.AEAD     { return hpke.ChaCha20Poly1305() }
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// SuiteOK reports whether the ids are the fixed suite.
func SuiteOK(kemID, kdfID, aeadID uint16) bool {
	return kemID == KEMID && kdfID == KDFID && aeadID == AEADID
}

func appendField(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

// fieldsFit reports whether every field fits a 2-byte length prefix.
func fieldsFit(fields ...string) bool {
	for _, f := range fields {
		if len(f) > 0xffff {
			return false
		}
	}
	return true
}

// Info builds the HPKE info string for a connector and issuer.
func Info(connectorID, issuer string) ([]byte, error) {
	if !fieldsFit(connectorID, issuer) {
		return nil, errors.New("credkey: info field too long")
	}
	b := appendField(nil, InfoLabel)
	b = appendField(b, connectorID)
	return appendField(b, issuer), nil
}

// AAD builds the AEAD associated data for a request token id and login.
func AAD(jti, login string) ([]byte, error) {
	if !fieldsFit(jti, login) {
		return nil, errors.New("credkey: aad field too long")
	}
	b := appendField(nil, AADLabel)
	b = appendField(b, jti)
	return appendField(b, login), nil
}

// KID returns the key id of a raw X25519 public key.
func KID(rawPublic []byte) string {
	sum := sha256.Sum256(rawPublic)
	return b64(sum[:])
}

// Seal encrypts password to the raw public key with the fixed suite. It is
// what the Worker does; the agent uses it only in tests and in the reference
// client.
func Seal(rawPublic []byte, info, aad, password []byte) (enc, ct []byte, err error) {
	pub, err := kem().NewPublicKey(rawPublic)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pub, kdf(), aead(), info)
	if err != nil {
		return nil, nil, err
	}
	ct, err = sender.Seal(aad, password)
	if err != nil {
		return nil, nil, err
	}
	return enc, ct, nil
}

// open decrypts with one private key.
func open(priv hpke.PrivateKey, enc, ct, info, aad []byte) ([]byte, error) {
	if len(enc) != EncSize || len(ct) <= aeadTagSize || len(ct) > MaxCiphertextSize {
		return nil, ErrDecrypt
	}
	r, err := hpke.NewRecipient(enc, priv, kdf(), aead(), info)
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := r.Open(aad, ct)
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(pt) < MinPasswordBytes || len(pt) > MaxPasswordBytes {
		clear(pt)
		return nil, ErrDecrypt
	}
	return pt, nil
}
