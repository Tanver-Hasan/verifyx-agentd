package reqauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const connectorID = "conn_123"

type fixture struct {
	t      *testing.T
	srv    *httptest.Server
	issuer string
	now    time.Time

	mu      sync.Mutex
	keys    map[string]*ecdsa.PrivateKey
	publish []string
	hits    int
	down    bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Unix(1_800_000_000, 0), keys: map[string]*ecdsa.PrivateKey{}}
	f.addKey("k1", true)
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		if f.down || r.URL.Path != JWKSPath {
			http.Error(w, "nope", http.StatusServiceUnavailable)
			return
		}
		set := jose.JSONWebKeySet{}
		for _, kid := range f.publish {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &f.keys[kid].PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"})
		}
		b, _ := json.Marshal(set)
		// Append a key type the bridge cannot use; it must be skipped.
		b = []byte(strings.Replace(string(b), `{"keys":[`, `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","kid":"pq","pub":"AAAA"},`, 1))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(f.srv.Close)
	f.issuer = f.srv.URL
	return f
}

func (f *fixture) addKey(kid string, publish bool) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[kid] = k
	if publish {
		f.publish = append(f.publish, kid)
	}
}

func (f *fixture) verifier() *Verifier {
	v, err := New(Config{
		Issuer:      f.issuer,
		ConnectorID: connectorID,
		HTTPClient:  f.srv.Client(),
		Now:         func() time.Time { return f.now },
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

type tokenOpts struct {
	kid     string
	alg     jose.SignatureAlgorithm
	typ     string
	signKey any
	claims  map[string]any
	drop    []string
}

func bodyHash(b string) string {
	s := sha256.Sum256([]byte(b))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func (f *fixture) claims(method, path, body string) map[string]any {
	return map[string]any{
		"iss":         f.issuer,
		"aud":         []string{AudiencePrefix + connectorID},
		"iat":         f.now.Unix(),
		"exp":         f.now.Add(60 * time.Second).Unix(),
		"jti":         fmt.Sprintf("jti-%d", time.Now().UnixNano()),
		"htm":         method,
		"htu_path":    path,
		"body_sha256": bodyHash(body),
	}
}

func (f *fixture) token(o tokenOpts) string {
	f.t.Helper()
	if o.kid == "" {
		o.kid = "k1"
	}
	if o.alg == "" {
		o.alg = jose.ES256
	}
	if o.typ == "" {
		o.typ = TokenType
	}
	if o.signKey == nil {
		f.mu.Lock()
		o.signKey = f.keys[o.kid]
		f.mu.Unlock()
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: o.alg, Key: o.signKey},
		(&jose.SignerOptions{}).WithType(jose.ContentType(o.typ)).WithHeader("kid", o.kid))
	if err != nil {
		f.t.Fatal(err)
	}
	for _, d := range o.drop {
		delete(o.claims, d)
	}
	tok, err := jwt.Signed(sig).Claims(o.claims).Serialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func request(method, path, body, token string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func reasonOf(t *testing.T, err error) string {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("expected *Error, got %v", err)
	}
	return ae.Reason
}

func TestVerifyAcceptsValidToken(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	body := `{"scope":"sub"}`
	tok := f.token(tokenOpts{claims: f.claims("POST", "/v1/search", body)})
	got, err := v.Verify(context.Background(), request("POST", "/v1/search", body, tok))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(got.Body) != body {
		t.Fatalf("body = %q", got.Body)
	}
	// Bodiless GET uses the hash of the empty string.
	tok = f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	if _, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok)); err != nil {
		t.Fatalf("Verify GET: %v", err)
	}
	if bodyHash("") != "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" {
		t.Fatal("empty body hash constant in package doc is wrong")
	}
}

func TestVerifyRejections(t *testing.T) {
	f := newFixture(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	cases := []struct {
		name   string
		mutate func(c map[string]any, o *tokenOpts)
		method string
		path   string
		body   string
		want   string
	}{
		{name: "wrong alg ES384", mutate: func(_ map[string]any, o *tokenOpts) { o.alg = jose.ES384; o.signKey = p384 }, want: "malformed_or_disallowed_alg"},
		{name: "wrong alg HS256", mutate: func(_ map[string]any, o *tokenOpts) { o.alg = jose.HS256; o.signKey = []byte(strings.Repeat("k", 32)) }, want: "malformed_or_disallowed_alg"},
		{name: "wrong typ", mutate: func(_ map[string]any, o *tokenOpts) { o.typ = "JWT" }, want: "bad_typ"},
		{name: "bad signature", mutate: func(_ map[string]any, o *tokenOpts) { o.signKey = other }, want: "bad_signature"},
		{name: "wrong iss", mutate: func(c map[string]any, _ *tokenOpts) { c["iss"] = "https://evil.example" }, want: "bad_iss"},
		{name: "wrong aud", mutate: func(c map[string]any, _ *tokenOpts) { c["aud"] = "urn:verifyx:connector:other" }, want: "bad_aud"},
		{name: "expired", mutate: func(c map[string]any, _ *tokenOpts) {
			c["iat"] = f.now.Add(-200 * time.Second).Unix()
			c["exp"] = f.now.Add(-100 * time.Second).Unix()
		}, want: "expired"},
		{name: "lifetime too long", mutate: func(c map[string]any, _ *tokenOpts) { c["exp"] = f.now.Add(121 * time.Second).Unix() }, want: "lifetime_too_long"},
		{name: "missing exp", mutate: func(_ map[string]any, o *tokenOpts) { o.drop = []string{"exp"} }, want: "missing_exp_or_iat"},
		{name: "missing iat", mutate: func(_ map[string]any, o *tokenOpts) { o.drop = []string{"iat"} }, want: "missing_exp_or_iat"},
		{name: "missing jti", mutate: func(_ map[string]any, o *tokenOpts) { o.drop = []string{"jti"} }, want: "missing_jti"},
		{name: "method mismatch", mutate: func(c map[string]any, _ *tokenOpts) { c["htm"] = "GET" }, want: "htm_mismatch"},
		{name: "path mismatch", mutate: func(c map[string]any, _ *tokenOpts) { c["htu_path"] = "/v1/health" }, want: "htu_mismatch"},
		{name: "query not bound", path: "/v1/search?x=1", want: "htu_mismatch"},
		{name: "body hash mismatch", body: `{"scope":"one"}`, want: "body_hash_mismatch"},
		{name: "unknown kid", mutate: func(_ map[string]any, o *tokenOpts) { o.kid = "nope"; o.signKey = other }, want: "unknown_kid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := f.verifier()
			c := f.claims("POST", "/v1/search", `{"scope":"sub"}`)
			o := tokenOpts{claims: c}
			if tc.mutate != nil {
				tc.mutate(c, &o)
			}
			method, path, body := "POST", "/v1/search", `{"scope":"sub"}`
			if tc.method != "" {
				method = tc.method
			}
			if tc.path != "" {
				path = tc.path
			}
			if tc.body != "" {
				body = tc.body
			}
			_, err := v.Verify(context.Background(), request(method, path, body, f.token(o)))
			if err == nil {
				t.Fatal("expected rejection")
			}
			if got := reasonOf(t, err); got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVerifyRejectsAlgNone(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"verifyx-bridge+jwt","kid":"k1"}`))
	payload, _ := json.Marshal(f.claims("GET", "/v1/health", ""))
	tok := hdr + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
	_, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok))
	if got := reasonOf(t, err); got != "malformed_or_disallowed_alg" {
		t.Fatalf("reason = %q", got)
	}
}

func TestVerifyRejectsMissingOrMalformedAuthorization(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	for _, h := range []string{"", "Basic abc", "Bearer", "Bearer a b"} {
		r := request("GET", "/v1/health", "", "")
		if h != "" {
			r.Header.Set("Authorization", h)
		}
		if _, err := v.Verify(context.Background(), r); err == nil {
			t.Fatalf("header %q accepted", h)
		}
	}
}

func TestVerifyRejectsReplayedJTI(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	tok := f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	if _, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok)); err != nil {
		t.Fatalf("first use: %v", err)
	}
	_, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok))
	if got := reasonOf(t, err); got != "replayed_jti" {
		t.Fatalf("reason = %q", got)
	}
}

func TestReplayCacheFailsClosedWhenFull(t *testing.T) {
	c := newReplayCache(2)
	now := time.Unix(100, 0)
	if c.add("a", now.Add(time.Minute), now) != "" || c.add("b", now.Add(time.Minute), now) != "" {
		t.Fatal("unexpected rejection")
	}
	if got := c.add("c", now.Add(time.Minute), now); got != "replay_cache_full" {
		t.Fatalf("got %q", got)
	}
	// Expired entries are evicted to make room.
	later := now.Add(2 * time.Minute)
	if got := c.add("c", later.Add(time.Minute), later); got != "" {
		t.Fatalf("after expiry got %q", got)
	}
}

func TestUnknownKidRefreshesOnceThenRateLimits(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	ok := f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	if _, err := v.Verify(context.Background(), request("GET", "/v1/health", "", ok)); err != nil {
		t.Fatal(err)
	}
	if f.hitCount() != 1 {
		t.Fatalf("hits = %d", f.hitCount())
	}
	// Rotation: a new key appears at the issuer. The next minFetch window
	// allows exactly one refresh, which finds it.
	f.addKey("k2", true)
	f.now = f.now.Add(31 * time.Second)
	rotated := f.token(tokenOpts{kid: "k2", claims: f.claims("GET", "/v1/health", "")})
	if _, err := v.Verify(context.Background(), request("GET", "/v1/health", "", rotated)); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	if f.hitCount() != 2 {
		t.Fatalf("hits after rotation = %d", f.hitCount())
	}
	// Unknown kid within the rate-limit window: no further fetch.
	f.addKey("k3", false)
	for range 5 {
		tok := f.token(tokenOpts{kid: "k3", claims: f.claims("GET", "/v1/health", "")})
		_, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok))
		if got := reasonOf(t, err); got != "unknown_kid" {
			t.Fatalf("reason = %q", got)
		}
	}
	if f.hitCount() != 2 {
		t.Fatalf("unknown kid forced fetches: hits = %d", f.hitCount())
	}
}

func TestJWKSUnreachableFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.setDown(true)
	v := f.verifier()
	tok := f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	_, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok))
	if got := reasonOf(t, err); got != "jwks_unavailable" {
		t.Fatalf("reason = %q", got)
	}
	// A cache older than its TTL is not used when the refresh fails.
	f.setDown(false)
	v = f.verifier()
	if _, err := v.Verify(context.Background(), request("GET", "/v1/health", "", tok)); err != nil {
		t.Fatal(err)
	}
	f.setDown(true)
	f.now = f.now.Add(11 * time.Minute)
	tok = f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	_, err = v.Verify(context.Background(), request("GET", "/v1/health", "", tok))
	if got := reasonOf(t, err); got != "jwks_unavailable" {
		t.Fatalf("stale cache reason = %q", got)
	}
}

func TestJWKSRedirectNotFollowed(t *testing.T) {
	f := newFixture(t)
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, f.srv.URL+JWKSPath, http.StatusFound)
	}))
	defer redirector.Close()
	f.issuer = redirector.URL
	v, err := New(Config{Issuer: redirector.URL, ConnectorID: connectorID, HTTPClient: redirector.Client(), Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	tok := f.token(tokenOpts{claims: f.claims("GET", "/v1/health", "")})
	_, err = v.Verify(context.Background(), request("GET", "/v1/health", "", tok))
	if got := reasonOf(t, err); got != "jwks_unavailable" {
		t.Fatalf("reason = %q", got)
	}
}

func TestNewRejectsNonHTTPSIssuer(t *testing.T) {
	if _, err := New(Config{Issuer: "http://acme.example", ConnectorID: "c"}); err == nil {
		t.Fatal("http issuer accepted")
	}
}

func TestBodyTooLarge(t *testing.T) {
	f := newFixture(t)
	v := f.verifier()
	body := strings.Repeat("a", MaxBodyBytes+1)
	tok := f.token(tokenOpts{claims: f.claims("POST", "/v1/search", body)})
	_, err := v.Verify(context.Background(), request("POST", "/v1/search", body, tok))
	if got := reasonOf(t, err); got != "body_too_large" {
		t.Fatalf("reason = %q", got)
	}
}

func (f *fixture) hitCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

func (f *fixture) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}
