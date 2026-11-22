// Package enroll registers an agentd install with the VerifyX control plane.
// The customer pastes the connector's tunnel token (revealed in the console);
// enroll verifies it and returns the per-connector agent credential used for
// heartbeat and route-sync. The tunnel token itself is supplied by the caller
// and is never echoed.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/egress"
)

type enrollResponse struct {
	ConnectorID  string `json:"connector_id"`
	AgentToken   string `json:"agent_token"`
	RoutesURL    string `json:"routes_url"`
	HeartbeatURL string `json:"heartbeat_url"`
}

// Exchange posts the tunnel token to {controlPlane}/connectors/enroll and
// returns the agent credential. Tokens are returned to the caller and must
// not be logged.
func Exchange(ctx context.Context, controlPlane, tunnelToken string) (*enrollResponse, error) {
	controlPlane = strings.TrimRight(controlPlane, "/")
	if controlPlane == "" {
		return nil, fmt.Errorf("control plane URL is required")
	}
	if tunnelToken == "" {
		return nil, fmt.Errorf("tunnel token is required")
	}

	body, err := json.Marshal(map[string]string{"tunnel_token": tunnelToken})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		controlPlane+"/connectors/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := egress.Client(30 * time.Second)
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enroll request: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("enroll response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("enroll failed: HTTP %d", res.StatusCode)
	}
	var out enrollResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("enroll response parse: %w", err)
	}
	if out.ConnectorID == "" || out.AgentToken == "" {
		return nil, fmt.Errorf("enroll response missing credentials")
	}
	return &out, nil
}
