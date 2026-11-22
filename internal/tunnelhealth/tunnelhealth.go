// Package tunnelhealth reads cloudflared's readiness endpoint so the agent
// knows whether the tunnel has an edge connection, not only whether the
// cloudflared process is running.
//
// cloudflared (2025.7.0 and later) serves GET /ready on its metrics listener
// (--metrics <addr>): HTTP 200 when at least one edge connection is up and
// 503 otherwise, both with the body
//
//	{"status": <int>, "readyConnections": <uint>, "connectorId": "<uuid>"}
//
// The agent pins that listener to a loopback address (see package
// supervisor). The same listener also serves /metrics, where the
// cloudflared_tunnel_ha_connections gauge carries the same count; /ready is
// used because it is one small JSON document with an explicit verdict.
package tunnelhealth

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"
)

// Defaults.
const (
	DefaultInterval     = 15 * time.Second
	DefaultInitialDelay = 2 * time.Second
	requestTimeout      = 2 * time.Second
	maxBodyBytes        = 64 << 10
)

// Error kinds in Result.ErrorKind.
const (
	KindNoAddress        = "no_metrics_address"
	KindNotLoopback      = "not_loopback"
	KindUnreachable      = "unreachable"
	KindUnexpectedStatus = "unexpected_status"
	KindMalformed        = "malformed"
)

// Result is one readiness read. Ready is nil when readiness could not be
// determined; ErrorKind then says why.
type Result struct {
	Ready       *bool
	Connections int
	ErrorKind   string
}

// NewClient returns the client for the readiness endpoint: loopback only, no
// proxy, no redirects, a short timeout.
func NewClient() *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DisableKeepAlives:   true,
			MaxIdleConns:        1,
			TLSHandshakeTimeout: requestTimeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// isLoopbackHostPort accepts only an IP literal on loopback with a port.
func isLoopbackHostPort(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Check reads http://<addr>/ready once. It never panics on an unexpected
// response: anything it cannot interpret is "unknown" with an error kind.
func Check(ctx context.Context, client *http.Client, addr string) Result {
	if addr == "" {
		return Result{ErrorKind: KindNoAddress}
	}
	if !isLoopbackHostPort(addr) {
		return Result{ErrorKind: KindNotLoopback}
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/ready", nil)
	if err != nil {
		return Result{ErrorKind: KindUnreachable}
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return Result{ErrorKind: KindUnreachable}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusServiceUnavailable {
		return Result{ErrorKind: KindUnexpectedStatus}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBodyBytes+1))
	if err != nil || len(raw) > maxBodyBytes {
		return Result{ErrorKind: KindMalformed}
	}
	var body struct {
		ReadyConnections *int64 `json:"readyConnections"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.ReadyConnections == nil || *body.ReadyConnections < 0 || *body.ReadyConnections > 1<<16 {
		return Result{ErrorKind: KindMalformed}
	}
	conns := int(*body.ReadyConnections)
	// The HTTP status is cloudflared's verdict; a 200 that reports no
	// connections is treated as not ready.
	ready := res.StatusCode == http.StatusOK && conns > 0
	return Result{Ready: &ready, Connections: conns}
}

// Poll calls Check every interval (after initialDelay) against the address
// addr returns at that moment, and passes each result to report, until ctx
// is cancelled. An empty address (cloudflared not started yet) is skipped.
func Poll(ctx context.Context, addr func() string, initialDelay, interval time.Duration, report func(Result)) {
	client := NewClient()
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if a := addr(); a != "" {
			r := Check(ctx, client, a)
			if ctx.Err() != nil {
				return
			}
			report(r)
		}
		timer.Reset(interval)
	}
}
