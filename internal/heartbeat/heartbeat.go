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
}

func New(controlPlane, connectorID, agentToken, version string, interval time.Duration) *Sender {
	return &Sender{
		controlPlane: controlPlane,
		connectorID:  connectorID,
		agentToken:   agentToken,
		version:      version,
		interval:     interval,
		client:       &http.Client{Timeout: 15 * time.Second},
	}
}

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
		if s.send(ctx, payload) {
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

// send posts one heartbeat and reports whether the control plane recorded it.
func (s *Sender) send(ctx context.Context, payload Payload) bool {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("heartbeat marshal failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		return false
	}
	url := fmt.Sprintf("%s/connectors/%s/heartbeat", trimSlash(s.controlPlane), s.connectorID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		slog.Error("heartbeat request failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.agentToken)
	res, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("heartbeat failed", "event", "agentd_heartbeat_failed", "connector_id", s.connectorID, "error", err.Error())
		}
		return false
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	if res.StatusCode != http.StatusOK {
		slog.Warn("heartbeat rejected", "event", "agentd_heartbeat_rejected", "connector_id", s.connectorID, "status", res.StatusCode)
		return false
	}
	return true
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
