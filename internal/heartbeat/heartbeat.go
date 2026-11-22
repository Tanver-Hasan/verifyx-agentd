// Package heartbeat posts liveness to the control plane on an interval.
package heartbeat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
)

// Payload is the heartbeat body sent to {controlPlane}/connectors/{id}/heartbeat.
// Its fields match the control plane's ConnectorHeartbeatBody schema; that
// schema strips unknown keys, so a new field needs a control-plane change first.
type Payload struct {
	Version string `json:"version,omitempty"`
	Agents  *int   `json:"agents,omitempty"`
	Routes  *int   `json:"routes,omitempty"`
}

// Sender posts heartbeats until ctx is cancelled. Errors are logged and retried
// on the next tick — a missed heartbeat marks the connector degraded, never fatal.
type Sender struct {
	controlPlane string
	connectorID  string
	agentToken   string
	version      string
	interval     time.Duration
	client       *http.Client
	reporter     Reporter
}

// Reporter receives the outcome of every heartbeat: errKind is "" when the
// control plane recorded it (HTTP 200), otherwise a short code ("timeout",
// "connect_failed", "http_status", ...); httpStatus is 0 without a response.
type Reporter interface {
	HeartbeatResult(httpStatus int, errKind string)
}

func New(controlPlane, connectorID, agentToken, version string, interval time.Duration) *Sender {
	return &Sender{
		controlPlane: controlPlane,
		connectorID:  connectorID,
		agentToken:   agentToken,
		version:      version,
		interval:     interval,
		client:       egress.Client(15 * time.Second),
	}
}

// SetReporter sets the outcome reporter. Call it before Run.
func (s *Sender) SetReporter(r Reporter) { s.reporter = r }

// Run sends one heartbeat immediately, then on every interval tick. observe is
// called before each send for the current counts; the sender fills Version.
//
// The control plane writes a connector_events row for every heartbeat that
// carries agents or routes, so each count is sent only when it differs from the
// last value the control plane accepted (and again after a rejected send).
func (s *Sender) Run(ctx context.Context, observe func() Payload) {
	var last Payload
	tick := func() {
		current := observe()
		payload := Payload{Version: s.version}
		if payload.Version == "" {
			payload.Version = "dev"
		}
		if changed(current.Agents, last.Agents) {
			payload.Agents = current.Agents
		}
		if changed(current.Routes, last.Routes) {
			payload.Routes = current.Routes
		}
		status, errKind := s.send(ctx, payload)
		if s.reporter != nil && ctx.Err() == nil {
			s.reporter.HeartbeatResult(status, errKind)
		}
		if errKind == "" {
			if payload.Agents != nil {
				last.Agents = payload.Agents
			}
			if payload.Routes != nil {
				last.Routes = payload.Routes
			}
		}
	}
	tick()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

func changed(current, last *int) bool {
	if current == nil {
		return false
	}
	return last == nil || *current != *last
}

// send posts one heartbeat. It returns the HTTP status (0 without a
// response) and an error kind, "" when the control plane recorded it.
func (s *Sender) send(ctx context.Context, payload Payload) (int, string) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("heartbeat marshal failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		return 0, "internal"
	}
	url := fmt.Sprintf("%s/connectors/%s/heartbeat", trimSlash(s.controlPlane), s.connectorID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		slog.Error("heartbeat request failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		return 0, "internal"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.agentToken)
	res, err := s.client.Do(req)
	if err != nil {
		kind := egress.ErrorKind(err)
		if ctx.Err() == nil {
			slog.Warn("heartbeat failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error_kind", kind, "error", err.Error())
		}
		return 0, kind
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	if res.StatusCode != http.StatusOK {
		slog.Warn("heartbeat rejected", "event", "agentd_heartbeat_rejected", "connector_id", s.connectorID, "status", res.StatusCode)
		return res.StatusCode, "http_status"
	}
	return res.StatusCode, ""
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
