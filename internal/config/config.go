// Package config loads and persists verifyx-agentd local state.
// Secrets (tunnel token, agent token) live only in the state file, which is
// owner-only (mode 0600 on Unix, a protected owner-only DACL on Windows; see
// package localfile), and are never written to logs.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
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
// A state file that anyone other than its owner can read or change is
// refused (it holds the tunnel token and the agent credential, which may
// already have been read): the error names the command that restricts it.
func Load(path string) (*State, error) {
	if err := localfile.CheckOwnerOnly(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("state %s: %w", path, err)
	}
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
// returning. Diagnostics and the support bundle use it instead of Load. It
// does not check the file's permissions (doctor reports them).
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

// Save writes the state file atomically and owner-only (localfile.WriteOwnerOnly).
func Save(path string, state *State) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	defer clear(raw)
	return localfile.WriteOwnerOnly(path, raw)
}
