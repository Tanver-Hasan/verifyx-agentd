// Package config loads and persists verifyx-agentd local state.
// Secrets (tunnel token, agent token) live only in the state file with 0600
// permissions and are never written to logs.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// State is the on-disk enrollment record written by `enroll` and read by `run`.
type State struct {
	ConnectorID  string `json:"connector_id"`
	TunnelToken  string `json:"tunnel_token"`
	AgentToken   string `json:"agent_token"`
	ControlPlane string `json:"control_plane"`
}

// DefaultStatePath returns ~/.verifyx-agentd/state.json (or VERIFYX_AGENTD_STATE).
func DefaultStatePath() (string, error) {
	if override := os.Getenv("VERIFYX_AGENTD_STATE"); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home dir: %w", err)
	}
	return filepath.Join(home, ".verifyx-agentd", "state.json"), nil
}

// Load reads the state file. Missing file is an error — run `enroll` first.
func Load(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read state %s: %w (run `verifyx-agentd enroll` first)", path, err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if state.ConnectorID == "" || state.TunnelToken == "" || state.AgentToken == "" || state.ControlPlane == "" {
		return nil, fmt.Errorf("state %s is incomplete; re-run `verifyx-agentd enroll`", path)
	}
	return &state, nil
}

// Public is the non-secret part of the state file.
type Public struct {
	ConnectorID  string `json:"connector_id"`
	ControlPlane string `json:"control_plane"`
}

// LoadPublic reads only the connector id and control plane URL from the
// state file. The tunnel token and agent credential are never decoded into a
// value: the decoder skips them, and the raw bytes are zeroed before
// returning. Diagnostics and the support bundle use it instead of Load.
func LoadPublic(path string) (*Public, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read state %s: %w", path, err)
	}
	defer clear(raw)
	var pub Public
	if err := json.Unmarshal(raw, &pub); err != nil {
		// The decoder's error names a type or an offset, never a value.
		return nil, fmt.Errorf("parse state %s: invalid JSON", path)
	}
	return &pub, nil
}

// Save writes the state file atomically with owner-only permissions.
func Save(path string, state *State) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	return nil
}
