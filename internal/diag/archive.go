package diag

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bundle"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/doctor"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/localfile"
)

// NotIncluded is the manifest's statement of what the archive never holds.
var NotIncluded = []string{
	"the connector transport credential and the agent credential (state.json is never read beyond the connector id and control plane URL)",
	"the directory bind password (read in memory for the bind test only) and the bind DN and base DN (shown as set)",
	"the bridge's HPKE private key (bridge-hpke.key is never read)",
	"the status and console tokens and console one-time codes",
	"proxy user names and passwords",
	"user passwords, and directory entries: no user DNs, login names or attribute values",
}

// VerboseFiles name host names and addresses of the connector network,
// the control plane, the issuer and the directory server.
var VerboseFiles = []string{"reachability.verbose.json", "doctor.json"}

// Step is one checklist line in summary.json.
type Step struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Finding    string `json:"finding"`
	Next       string `json:"next,omitempty"`
}

// Summary is summary.json, and what "diag --json" prints.
type Summary struct {
	Tool           string    `json:"tool"`
	Version        string    `json:"version"`
	Started        time.Time `json:"started"`
	Finished       time.Time `json:"finished"`
	DurationMS     int64     `json:"duration_ms"`
	OK             int       `json:"ok"`
	Warnings       int       `json:"warnings"`
	Failed         int       `json:"failed"`
	Skipped        int       `json:"skipped"`
	Enrolled       bool      `json:"enrolled"`
	AgentRunning   bool      `json:"agent_running"`
	LikelyCause    Cause     `json:"likely_cause"`
	Steps          []Step    `json:"steps"`
	TracerouteHint string    `json:"traceroute_hint"`
	Archive        *Archive  `json:"archive,omitempty"`
}

// Archive describes the written archive (in --json output only).
type Archive struct {
	Path  string   `json:"path"`
	Bytes int64    `json:"bytes"`
	Files []string `json:"files"`
}

// Summary returns the run's summary. Findings are the neutral texts
// (no connector network host names), as in the terminal.
func (r *Result) Summary() Summary {
	s := Summary{Tool: "verifyx-agentd diag", Version: r.version, Started: r.Started, Finished: r.Finished,
		DurationMS: r.Finished.Sub(r.Started).Milliseconds(), Enrolled: r.Enrolled, AgentRunning: r.AgentRunning,
		LikelyCause: r.Cause, TracerouteHint: r.TracerouteHint, Steps: []Step{}}
	s.OK, s.Warnings, s.Failed, s.Skipped = r.Counts()
	for _, st := range r.Steps {
		s.Steps = append(s.Steps, Step{Name: st.Name, Status: st.Status, DurationMS: st.DurationMS, Finding: st.Text(false), Next: st.Hint})
	}
	return s
}

// StatusWord is the word the terminal shows, as doctor prints it.
func StatusWord(r doctor.Report) string {
	switch {
	case r.Failed():
		return "FAIL"
	case r.Status == doctor.StatusWarn:
		return "WARN"
	case r.Status == doctor.StatusSkipped:
		return "SKIP"
	}
	return "ok"
}

// StepLine is one checklist line: name, status, duration, finding, and
// for anything not ok the next step on its own line.
func StepLine(r doctor.Report) string {
	line := fmt.Sprintf("%-26s %-4s %6s  %s\n", r.Name, StatusWord(r), fmt.Sprintf("%dms", r.DurationMS), r.Text(false))
	if r.Hint != "" && r.Status != doctor.StatusOK {
		line += fmt.Sprintf("%-26s %-4s %6s  next: %s\n", "", "", "", r.Hint)
	}
	return line
}

// SummaryText is summary.txt and the terminal's closing block.
func (r *Result) SummaryText() string {
	var b strings.Builder
	ok, warn, fail, skipped := r.Counts()
	fmt.Fprintf(&b, "verifyx-agentd diag %s\n", r.version)
	fmt.Fprintf(&b, "started %s, took %s\n\n", r.Started.Format(time.RFC3339), r.Finished.Sub(r.Started).Round(time.Second))
	for _, s := range r.Steps {
		b.WriteString(StepLine(s))
	}
	fmt.Fprintf(&b, "\nresult: %d ok, %d warning(s), %d failed, %d skipped\n", ok, warn, fail, skipped)
	if r.Cause.Hop != "" {
		fmt.Fprintf(&b, "most likely cause: %s. %s\n", r.Cause.Hop, r.Cause.Summary)
	} else {
		fmt.Fprintf(&b, "most likely cause: %s\n", r.Cause.Summary)
	}
	fmt.Fprintf(&b, "next step: %s\n", r.Cause.Action)
	fmt.Fprintf(&b, "\ndiag sends no ICMP and measures no packet loss. If you suspect loss on the path, run separately:\n  %s\n", r.TracerouteHint)
	return b.String()
}

// Archive returns every file of the archive in order: summary.txt,
// summary.json, the collected files, and manifest.json last.
func (r *Result) Archive() []bundle.Entry {
	entries := []bundle.Entry{
		{Name: "summary.txt", Content: []byte(r.SummaryText())},
		{Name: "summary.json", Content: jsonDoc(r.Summary())},
	}
	entries = append(entries, r.Entries...)
	type file struct {
		Name   string `json:"name"`
		Bytes  int    `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	m := struct {
		Tool        string            `json:"tool"`
		Version     string            `json:"version"`
		Started     time.Time         `json:"started"`
		Finished    time.Time         `json:"finished"`
		Flags       map[string]string `json:"flags"`
		Files       []file            `json:"files"`
		Verbose     []string          `json:"files_with_network_host_names"`
		NotIncluded []string          `json:"not_included"`
	}{Tool: "verifyx-agentd diag", Version: r.version, Started: r.Started, Finished: r.Finished, Flags: r.flags,
		Verbose: VerboseFiles, NotIncluded: NotIncluded}
	if m.Flags == nil {
		m.Flags = map[string]string{}
	}
	for _, e := range entries {
		sum := sha256.Sum256(e.Content)
		m.Files = append(m.Files, file{Name: e.Name, Bytes: len(e.Content), SHA256: hex.EncodeToString(sum[:])})
	}
	return append(entries, bundle.Entry{Name: "manifest.json", Content: jsonDoc(m)})
}

// ErrExists is returned by WriteArchive when the output exists and force
// is not set.
var ErrExists = errors.New("already exists (use --force to overwrite)")

// WriteArchive writes entries as a zip to path, owner-only (through
// internal/localfile: mode 0600, or a protected DACL on Windows). It
// refuses an existing path unless force. It returns the archive's size.
func WriteArchive(path string, force bool, entries []bundle.Entry, stamp time.Time) (int64, error) {
	if _, err := os.Lstat(path); err == nil && !force {
		return 0, fmt.Errorf("%s %w", path, ErrExists)
	}
	var buf bytes.Buffer
	if err := bundle.WriteZip(&buf, entries, stamp); err != nil {
		return 0, err
	}
	if err := localfile.WriteOwnerOnly(path, buf.Bytes()); err != nil {
		return 0, err
	}
	return int64(buf.Len()), nil
}

// Names lists entry names in archive order.
func Names(entries []bundle.Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name)
	}
	return out
}

func jsonDoc(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte(`{"note":"could not encode"}` + "\n")
	}
	return buf.Bytes()
}
