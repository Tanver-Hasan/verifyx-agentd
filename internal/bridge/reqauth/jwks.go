package reqauth

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const maxJWKSBytes = 256 << 10

// jwksCache holds the issuer's ES256 keys. It fails closed: when the cache is
// older than ttl and cannot be refreshed, no key is returned. Fetches are
// serialized and at most one happens per minFetch interval.
type jwksCache struct {
	url      string
	client   *http.Client
	ttl      time.Duration
	minFetch time.Duration
	now      func() time.Time
	onFetch  func(ok bool, kids []string)

	mu          sync.Mutex
	keys        map[string]*ecdsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	fetches     int
}

func (c *jwksCache) key(ctx context.Context, kid string) (*ecdsa.PublicKey, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.keys == nil || now.Sub(c.fetchedAt) >= c.ttl {
		if c.mayFetch(now) {
			c.refresh(ctx, now)
		}
		if c.keys == nil || now.Sub(c.fetchedAt) >= c.ttl {
			return nil, "jwks_unavailable"
		}
	}
	if k, ok := c.keys[kid]; ok {
		return k, ""
	}
	// Unknown kid: the issuer may have rotated. Refresh once, rate-limited.
	if c.mayFetch(now) {
		c.refresh(ctx, now)
		if k, ok := c.keys[kid]; ok {
			return k, ""
		}
	}
	return nil, "unknown_kid"
}

func (c *jwksCache) mayFetch(now time.Time) bool {
	return c.lastAttempt.IsZero() || now.Sub(c.lastAttempt) >= c.minFetch
}

// refresh replaces the key set on success and keeps the old one on failure.
func (c *jwksCache) refresh(ctx context.Context, now time.Time) {
	c.lastAttempt = now
	c.fetches++
	keys, err := c.fetch(ctx)
	if c.onFetch != nil {
		kids := make([]string, 0, len(keys))
		for kid := range keys {
			kids = append(kids, kid)
		}
		sort.Strings(kids)
		c.onFetch(err == nil, kids)
	}
	if err != nil {
		return
	}
	c.keys = keys
	c.fetchedAt = now
}

func (c *jwksCache) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	// Detach from the caller's cancellation (the result serves every waiter)
	// but keep its values; the client timeout bounds the request.
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("jwks: unexpected status")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxJWKSBytes {
		return nil, errors.New("jwks: response too large")
	}
	// Decode each key separately: the issuer also publishes keys this
	// bridge cannot use (for example ML-DSA), which must not break parsing.
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	keys := make(map[string]*ecdsa.PublicKey)
	for _, rk := range set.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(rk); err != nil {
			continue
		}
		if pub, ok := usableKey(k); ok {
			if _, dup := keys[k.KeyID]; !dup {
				keys[k.KeyID] = pub
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks: no usable ES256 keys")
	}
	return keys, nil
}

// replayCache remembers accepted jti values until they expire. It is bounded;
// when it is full of unexpired entries new tokens are refused (fail closed).
type replayCache struct {
	mu      sync.Mutex
	max     int
	entries map[string]time.Time
}

func newReplayCache(max int) *replayCache {
	return &replayCache{max: max, entries: make(map[string]time.Time)}
}

// add records jti until expires. It returns a failure reason or "".
func (c *replayCache) add(jti string, expires, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[jti]; ok && now.Before(exp) {
		return "replayed_jti"
	}
	if len(c.entries) >= c.max {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			return "replay_cache_full"
		}
	}
	c.entries[jti] = expires
	return ""
}
