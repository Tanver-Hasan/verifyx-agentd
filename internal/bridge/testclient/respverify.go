package testclient

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
)

// MaxResponseAge bounds how far a response signature's iat may be from the
// verifier's clock, in either direction. It is this reference client's
// choice; the request token itself lives 60 s.
const MaxResponseAge = 120 * time.Second

// ErrResponseSignature is wrapped by every response verification failure.
var ErrResponseSignature = errors.New("testclient: bridge response signature invalid")

func sigErr(reason string) error { return fmt.Errorf("%w: %s", ErrResponseSignature, reason) }

// VerifyResponse checks the VerifyX-Bridge-Signature value sig of one
// response, exactly as the VerifyX Worker must before it trusts the
// response:
//
//  1. sig is present (a missing header fails: every response after the
//     request token was verified is signed).
//  2. It parses as a compact JWS with alg ES256 only (go-jose), one
//     signature, protected header typ "verifyx-bridge-response+jws" and a
//     kid.
//  3. kid names a key the control plane published for this connector in
//     bridge_response_keys (keys, from the heartbeat, never from the
//     tunnel); a key past its not_after is refused.
//  4. The signature verifies with that key.
//  5. The payload's jti is the request token's jti, its status the HTTP
//     status received, its body_sha256 the base64url SHA-256 of the exact
//     body bytes received, and its iat within MaxResponseAge of now.
//     Unknown payload members are ignored.
func VerifyResponse(sig string, keys []respkey.PublicKey, jti string, status int, body []byte, now time.Time) error {
	if sig == "" {
		return sigErr("missing")
	}
	obj, err := jose.ParseSigned(sig, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return sigErr("malformed")
	}
	if len(obj.Signatures) != 1 {
		return sigErr("signature count")
	}
	h := obj.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != respkey.Type {
		return sigErr("typ")
	}
	if h.Algorithm != respkey.Algorithm || h.KeyID == "" {
		return sigErr("header")
	}
	var key *respkey.PublicKey
	for i := range keys {
		if keys[i].KID == h.KeyID {
			key = &keys[i]
			break
		}
	}
	if key == nil {
		return sigErr("unknown kid")
	}
	if key.NotAfter != nil && !now.Before(*key.NotAfter) {
		return sigErr("key past not_after")
	}
	pub, err := key.ECDSA()
	if err != nil {
		return sigErr("bad key")
	}
	raw, err := obj.Verify(pub)
	if err != nil {
		return sigErr("signature")
	}
	var p struct {
		JTI        *string `json:"jti"`
		Status     *int    `json:"status"`
		BodySHA256 *string `json:"body_sha256"`
		IAT        *int64  `json:"iat"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.JTI == nil || p.Status == nil || p.BodySHA256 == nil || p.IAT == nil {
		return sigErr("payload")
	}
	if subtle.ConstantTimeCompare([]byte(*p.JTI), []byte(jti)) != 1 {
		return sigErr("jti")
	}
	if *p.Status != status {
		return sigErr("status")
	}
	if subtle.ConstantTimeCompare([]byte(*p.BodySHA256), []byte(respkey.BodySHA256(body))) != 1 {
		return sigErr("body_sha256")
	}
	if d := now.Sub(time.Unix(*p.IAT, 0)); d > MaxResponseAge || d < -MaxResponseAge {
		return sigErr("iat")
	}
	return nil
}

// Response is one bridge response as received, before any verification.
type Response struct {
	JTI       string
	Status    int
	Body      []byte
	Signature string
}

// Verify checks the response's signature against the published keys.
func (r *Response) Verify(keys []respkey.PublicKey, now time.Time) error {
	return VerifyResponse(r.Signature, keys, r.JTI, r.Status, r.Body, now)
}

// Send signs a request token for method and path over the exact body with
// jti, sends it and returns the response unverified (tests that tamper with
// it use this; callers that trust the answer use Post or Get with
// ResponseKeys set).
func (c *Client) Send(ctx context.Context, method, path string, body []byte, jti string) (*Response, error) {
	tok, err := c.Token(method, path, body, jti)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if method != http.MethodGet {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return &Response{JTI: jti, Status: resp.StatusCode, Body: b, Signature: resp.Header.Get(respkey.Header)}, nil
}

// do sends and, when ResponseKeys is set, verifies the response; on a
// verification failure it returns the status and body with an error
// wrapping ErrResponseSignature, and the caller must not trust either.
func (c *Client) do(ctx context.Context, method, path string, body []byte, jti string) (int, []byte, error) {
	r, err := c.Send(ctx, method, path, body, jti)
	if err != nil {
		return 0, nil, err
	}
	if c.ResponseKeys != nil {
		now := time.Now
		if c.Now != nil {
			now = c.Now
		}
		if err := r.Verify(c.ResponseKeys, now()); err != nil {
			return r.Status, r.Body, err
		}
	}
	return r.Status, r.Body, nil
}

// Get performs GET path (GET /v1/health) with a request token over the
// empty body and returns the HTTP status and response body.
func (c *Client) Get(ctx context.Context, path string) (int, []byte, error) {
	return c.do(ctx, http.MethodGet, path, nil, NewJTI())
}
