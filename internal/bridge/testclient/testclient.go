// Package testclient is the reference client for the directory bridge's
// POST /v1/verify-credentials and POST /v1/resolve-groups (ResolveGroups:
// the same request token over the JSON body, no password). For
// verify-credentials it does exactly what the VerifyX tenant
// Worker must do, in the required order, so the Worker implementation can
// be compared with it line by line.
//
//  1. Pick a fresh jti for the request token.
//  2. HPKE-encrypt the password to the bridge key (credkey.Seal) with
//     info = credkey.Info(connector_id, issuer) and
//     aad  = credkey.AAD(jti, login), login exactly as it goes in the body.
//  3. Build the JSON body with kid, enc and ct (base64url, no padding).
//  4. Sign a verifyx-bridge+jwt (ES256) over method, path and the SHA-256 of
//     that exact body, with the same jti (package reqauth's claim profile).
//  5. POST the body with "Authorization: Bearer <token>".
//  6. Verify the VerifyX-Bridge-Signature response header against the
//     bridge_response_keys the control plane published (VerifyResponse)
//     before trusting the status or the body.
//
// It is used by the bridge's tests and for local trials; the agent itself
// never imports it.
package testclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
)

// Client calls a bridge as the tenant Worker would.
type Client struct {
	// BaseURL is the bridge's URL, e.g. "http://127.0.0.1:7391".
	BaseURL     string
	Issuer      string
	ConnectorID string
	// SigningKey and KeyID are the tenant's ES256 token-signing key and the
	// kid under which the issuer's JWKS publishes it.
	SigningKey *ecdsa.PrivateKey
	KeyID      string
	HTTP       *http.Client
	// ResponseKeys are the bridge's published response-signing keys
	// (heartbeat bridge_response_keys, from the control plane, never from
	// the tunnel). When set, Post, Get, VerifyCredentials and ResolveGroups
	// verify every response with VerifyResponse and return an error
	// wrapping ErrResponseSignature when it does not verify; a response
	// refused before the request token was verified (401) is unsigned and
	// fails too. Nil skips verification.
	ResponseKeys []respkey.PublicKey
	// Now overrides the clock for the iat check (tests).
	Now func() time.Time
}

// Password is the request body's password object.
type Password struct {
	KID  string `json:"kid"`
	Enc  string `json:"enc"`
	CT   string `json:"ct"`
	KEM  uint16 `json:"kem"`
	KDF  uint16 `json:"kdf"`
	AEAD uint16 `json:"aead"`
}

// Request is the request body.
type Request struct {
	Login           string   `json:"login"`
	LoginAttributes []string `json:"login_attributes,omitempty"`
	Password        Password `json:"password"`
	Attributes      []string `json:"attributes,omitempty"`
	Groups          string   `json:"groups,omitempty"`
}

// Input is one verification.
type Input struct {
	Login           string
	Password        string
	LoginAttributes []string
	Attributes      []string
	Groups          string
	// BridgeKey is the bridge's published public key (from the control
	// plane, never from the tunnel).
	BridgeKey credkey.PublicKey
}

// NewJTI returns a random request token id.
func NewJTI() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Body builds the encrypted request body for jti.
func (c *Client) Body(in Input, jti string) ([]byte, error) {
	info, err := credkey.Info(c.ConnectorID, c.Issuer)
	if err != nil {
		return nil, err
	}
	aad, err := credkey.AAD(jti, in.Login)
	if err != nil {
		return nil, err
	}
	enc, ct, err := credkey.Seal(in.BridgeKey.Public, info, aad, []byte(in.Password))
	if err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return json.Marshal(Request{
		Login: in.Login, LoginAttributes: in.LoginAttributes, Attributes: in.Attributes, Groups: in.Groups,
		Password: Password{KID: in.BridgeKey.KID, Enc: b64(enc), CT: b64(ct), KEM: credkey.KEMID, KDF: credkey.KDFID, AEAD: credkey.AEADID},
	})
}

// Token signs the request token for one request.
func (c *Client) Token(method, path string, body []byte, jti string) (string, error) {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.SigningKey},
		(&jose.SignerOptions{}).WithType(reqauth.TokenType).WithHeader("kid", c.KeyID))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	now := time.Now()
	return jwt.Signed(sig).Claims(map[string]any{
		"iss":         c.Issuer,
		"aud":         reqauth.AudiencePrefix + c.ConnectorID,
		"iat":         now.Unix(),
		"exp":         now.Add(60 * time.Second).Unix(),
		"jti":         jti,
		"htm":         method,
		"htu_path":    path,
		"body_sha256": base64.RawURLEncoding.EncodeToString(sum[:]),
	}).Serialize()
}

// VerifyCredentials performs one POST /v1/verify-credentials and returns
// the HTTP status and response body.
func (c *Client) VerifyCredentials(ctx context.Context, in Input) (int, []byte, error) {
	const path = "/v1/verify-credentials"
	jti := NewJTI()
	body, err := c.Body(in, jti)
	if err != nil {
		return 0, nil, err
	}
	return c.Post(ctx, path, body, jti)
}

// ResolveRequest is the POST /v1/resolve-groups request body.
type ResolveRequest struct {
	// ObjectGUID is the user id (a canonical UUID, either case accepted)
	// as /v1/verify-credentials returns it
	// in user.object_guid.
	ObjectGUID string `json:"object_guid"`
	// Groups is "direct" (the default when empty) or "nested".
	Groups string `json:"groups,omitempty"`
}

// ResolveGroups performs one POST /v1/resolve-groups (no password, so no
// HPKE) and returns the HTTP status and response body.
func (c *Client) ResolveGroups(ctx context.Context, in ResolveRequest) (int, []byte, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return 0, nil, err
	}
	return c.Post(ctx, "/v1/resolve-groups", body, NewJTI())
}

// Post signs a request token for POST path over the exact body with jti
// and sends it, returning the HTTP status and response body.
func (c *Client) Post(ctx context.Context, path string, body []byte, jti string) (int, []byte, error) {
	return c.do(ctx, http.MethodPost, path, body, jti)
}

// Result is the response body of a completed check (HTTP 200). A Worker
// must show account state (locked, disabled, expired, must change) only
// when PasswordVerified is true, and treat every other non-ok result like a
// wrong password on the login page.
type Result struct {
	Result           string `json:"result"`
	PasswordVerified bool   `json:"password_verified"`
	User             *struct {
		DN         string                     `json:"dn"`
		ObjectGUID string                     `json:"object_guid"`
		Attributes map[string]json.RawMessage `json:"attributes"`
	} `json:"user"`
	Groups []struct {
		DN         string `json:"dn"`
		ObjectGUID string `json:"object_guid"`
		Name       string `json:"name"`
		// Primary marks the primary group; GUIDUnavailable a group whose
		// id the bridge could not read (ObjectGUID is then empty). Both
		// are absent from an older bridge.
		Primary         bool `json:"primary"`
		GUIDUnavailable bool `json:"guid_unavailable"`
	} `json:"groups"`
	GroupsTruncated bool   `json:"groups_truncated"`
	GroupsFallback  string `json:"groups_fallback"`
	// GroupsMechanism is "member_of", "in_chain" or "direct_fallback";
	// absent from an older bridge.
	GroupsMechanism   string `json:"groups_mechanism"`
	RetryAfterSeconds int    `json:"retry_after_seconds"`
	// AccountRef is the opaque per-account reference (package accountref)
	// on a failed check of a found account: invalid_credentials,
	// account_disabled, account_locked, password_expired,
	// must_change_password, account_expired, logon_not_permitted and
	// throttled. Absent on ok, not_found, ambiguous and
	// directory_unavailable, when the account's id is unreadable, and from
	// an older bridge. Count failures per AccountRef when present, otherwise
	// per typed login.
	AccountRef string `json:"account_ref"`
	Directory  struct {
		Kind string `json:"kind"`
	} `json:"directory"`
}

// ShowAccountState reports whether the login page may tell the user about
// the account's state (for example "your password has expired").
func (r Result) ShowAccountState() bool { return r.PasswordVerified && r.Result != "ok" }

// DecodeResult parses a 200 response body.
func DecodeResult(body []byte) (Result, error) {
	var r Result
	err := json.Unmarshal(body, &r)
	return r, err
}

// ResolveGroup is one group in a POST /v1/resolve-groups response (the same
// object as in /v1/verify-credentials).
type ResolveGroup struct {
	DN              string `json:"dn"`
	ObjectGUID      string `json:"object_guid"`
	Name            string `json:"name"`
	Primary         bool   `json:"primary"`
	GUIDUnavailable bool   `json:"guid_unavailable"`
}

// ResolveResult is the response body of a completed group lookup (HTTP
// 200). AccountEnabled, AccountStateKnown and Groups are present only for
// "ok". AccountStateKnown false means the directory gave no account state
// (not Active Directory, or unreadable); AccountEnabled is then true on a
// directory that is not Active Directory and false when the state could
// not be read.
type ResolveResult struct {
	Result            string         `json:"result"`
	AccountEnabled    *bool          `json:"account_enabled"`
	AccountStateKnown *bool          `json:"account_state_known"`
	Groups            []ResolveGroup `json:"groups"`
	GroupsMechanism   string         `json:"groups_mechanism"`
	GroupsTruncated   bool           `json:"groups_truncated"`
	GroupsFallback    string         `json:"groups_fallback"`
	RetryAfterSeconds int            `json:"retry_after_seconds"`
	Directory         struct {
		Kind string `json:"kind"`
	} `json:"directory"`
}

// DecodeResolveResult parses a 200 response body of /v1/resolve-groups.
func DecodeResolveResult(body []byte) (ResolveResult, error) {
	var r ResolveResult
	err := json.Unmarshal(body, &r)
	return r, err
}
