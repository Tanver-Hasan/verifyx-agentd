package statusapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

// ErrNotRunning means no running agent could be reached: there is no
// credentials file, or nothing answers on its address.
var ErrNotRunning = errors.New("agent is not running or its status listener is unreachable")

const maxResponseBytes = 4 << 20

// ReadCredentials reads status.token from stateDir. A missing file is
// ErrNotRunning (the agent removes it on a clean stop, and never writes it
// when the listener is off).
func ReadCredentials(stateDir string) (Credentials, error) {
	path := filepath.Join(stateDir, TokenFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Credentials{}, fmt.Errorf("%w (no %s)", ErrNotRunning, path)
	}
	if err != nil {
		return Credentials{}, fmt.Errorf("read %s: %w", path, err)
	}
	defer clear(raw)
	var c Credentials
	if err := json.Unmarshal(raw, &c); err != nil || c.Token == "" || loopback.ValidateListen(c.Addr) != nil {
		return Credentials{}, fmt.Errorf("%s is not a valid status token file", path)
	}
	return c, nil
}

// Client reads a running agent's status listener.
type Client struct {
	creds Credentials
	http  *http.Client
}

// NewClient returns a client for creds. It never uses a proxy and never
// follows redirects.
func NewClient(creds Credentials) *Client {
	return &Client{
		creds: creds,
		http: &http.Client{
			Timeout:       5 * time.Second,
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Snapshot fetches /status.
func (c *Client) Snapshot(ctx context.Context) (*status.Snapshot, error) {
	var s status.Snapshot
	if err := c.get(ctx, PathStatus, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Events fetches /events.
func (c *Client) Events(ctx context.Context) ([]status.Event, error) {
	var doc struct {
		Events []status.Event `json:"events"`
	}
	if err := c.get(ctx, PathEvents, &doc); err != nil {
		return nil, err
	}
	return doc.Events, nil
}

// TransportDebugLines fetches /debug/transport.
func (c *Client) TransportDebugLines(ctx context.Context) ([]string, error) {
	var doc struct {
		Lines []string `json:"lines"`
	}
	if err := c.get(ctx, PathTransportDebug, &doc); err != nil {
		return nil, err
	}
	return doc.Lines, nil
}

// StatusError is a non-200 answer from the listener.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	if e.Code == http.StatusUnauthorized {
		return "the status listener refused the token (is status.token from another agent start?)"
	}
	return fmt.Sprintf("the status listener answered HTTP %d", e.Code)
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.creds.Addr+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.creds.Token)
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w (%s)", ErrNotRunning, c.creds.Addr)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return &StatusError{Code: res.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return errors.New("status listener: response unreadable or too large")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("status listener: response is not valid JSON")
	}
	return nil
}

// Previous-agent states from PreviousAgent.
const (
	PreviousNone      = "none"
	PreviousRunning   = "running"
	PreviousUnclean   = "unclean_stop"
	previousProbeWait = 2 * time.Second
)

// PreviousAgent reports, before a new agent writes its own status.token,
// what an existing one says about the last agent on this state directory:
// "none" (no file: a clean stop, or the listener was off), "running"
// (something answers /healthz at its address: another agent is using this
// state directory) or "unclean_stop" (the file is left but nothing answers:
// the agent was killed). It only reads; it stops nothing.
func PreviousAgent(ctx context.Context, stateDir string) string {
	creds, err := ReadCredentials(stateDir)
	if err != nil {
		if errors.Is(err, ErrNotRunning) {
			return PreviousNone
		}
		return PreviousUnclean
	}
	ctx, cancel := context.WithTimeout(ctx, previousProbeWait)
	defer cancel()
	if _, err := NewClient(creds).Live(ctx); err != nil {
		return PreviousUnclean
	}
	return PreviousRunning
}

// Live fetches /healthz and returns its HTTP status (200 alive, 503 a loop
// is stuck). An unreachable listener is ErrNotRunning.
func (c *Client) Live(ctx context.Context) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.creds.Addr+PathHealthz, nil)
	if err != nil {
		return 0, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w (%s)", ErrNotRunning, c.creds.Addr)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
	_ = res.Body.Close()
	return res.StatusCode, nil
}
