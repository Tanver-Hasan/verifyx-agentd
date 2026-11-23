package console

import (
	"html"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestQuotePOSIX(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/opt/verifyx-agentd/verifyx-agentd", `'/opt/verifyx-agentd/verifyx-agentd'`},
		{"/opt/my agent/verifyx-agentd", `'/opt/my agent/verifyx-agentd'`},
		{"/opt/it's/verifyx-agentd", `'/opt/it'\''s/verifyx-agentd'`},
		{`/opt/$HOME/"x"/a;b`, `'/opt/$HOME/"x"/a;b'`},
		{"/opt/agentés/ü", `'/opt/agentés/ü'`},
		{"", `''`},
	} {
		if got := quotePOSIX(tc.in); got != tc.want {
			t.Errorf("quotePOSIX(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestQuotePowerShell(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`C:\Program Files\verifyx-agentd\verifyx-agentd.exe`, `"C:\Program Files\verifyx-agentd\verifyx-agentd.exe"`},
		{`\\fileserver\share\verifyx-agentd.exe`, `"\\fileserver\share\verifyx-agentd.exe"`},
		{`C:\Agents\Zoë\verifyx-agentd.exe`, `"C:\Agents\Zoë\verifyx-agentd.exe"`},
		{`C:\it's\a.exe`, `"C:\it's\a.exe"`},
		// Anything double quotes would expand or end goes in single quotes.
		{`C:\$env\a.exe`, `'C:\$env\a.exe'`},
		{"C:\\tick`\\a.exe", "'C:\\tick`\\a.exe'"},
		{`C:\it's $x\a.exe`, `'C:\it''s $x\a.exe'`},
		{"C:\\it\u2019s $x\\a.exe", "'C:\\it\u2019\u2019s $x\\a.exe'"},
		{"C:\\\u201Cq\u201D\\a.exe", "'C:\\\u201Cq\u201D\\a.exe'"},
		{"", `""`},
	} {
		if got := quotePowerShell(tc.in); got != tc.want {
			t.Errorf("quotePowerShell(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestQuoteCmd(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`C:\Program Files\verifyx-agentd\verifyx-agentd.exe`, `"C:\Program Files\verifyx-agentd\verifyx-agentd.exe"`},
		{`\\fileserver\share\a & b\verifyx-agentd.exe`, `"\\fileserver\share\a & b\verifyx-agentd.exe"`},
		{`C:\Zoë\a.exe`, `"C:\Zoë\a.exe"`},
		{`C:\bad"name\a.exe`, `"C:\badname\a.exe"`},
		{"", `""`},
	} {
		if got := quoteCmd(tc.in); got != tc.want {
			t.Errorf("quoteCmd(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestSignInCommands(t *testing.T) {
	win := signInCommands("windows", `C:\Program Files\verifyx-agentd\verifyx-agentd.exe`, `C:\ProgramData\verifyx-agentd\state.json`)
	want := []signInCommand{
		{"PowerShell", `& "C:\Program Files\verifyx-agentd\verifyx-agentd.exe" console url --state "C:\ProgramData\verifyx-agentd\state.json"`},
		{"Command Prompt", `"C:\Program Files\verifyx-agentd\verifyx-agentd.exe" console url --state "C:\ProgramData\verifyx-agentd\state.json"`},
	}
	if len(win) != 2 || win[0] != want[0] || win[1] != want[1] {
		t.Errorf("windows = %#v", win)
	}
	if got := signInCommands("windows", `C:\a\verifyx-agentd.exe`, ""); got[0].Line != `& "C:\a\verifyx-agentd.exe" console url` || got[1].Line != `"C:\a\verifyx-agentd.exe" console url` {
		t.Errorf("windows without state = %#v", got)
	}
	if got := signInCommands("windows", "", ""); got[0].Line != "verifyx-agentd.exe console url" || got[1].Line != "verifyx-agentd.exe console url" {
		t.Errorf("windows without executable = %#v", got)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		got := signInCommands(goos, "/opt/verifyx-agentd/verifyx-agentd", "/var/lib/verifyx-agentd/state.json")
		if len(got) != 1 || got[0].Line != `'/opt/verifyx-agentd/verifyx-agentd' console url --state '/var/lib/verifyx-agentd/state.json'` {
			t.Errorf("%s = %#v", goos, got)
		}
	}
	if got := signInCommands("linux", "", ""); got[0].Line != "verifyx-agentd console url" {
		t.Errorf("linux without executable = %#v", got)
	}
	if !strings.Contains(signInRunAs("windows"), "Run as administrator") || strings.Contains(signInRunAs("linux"), "administrator") {
		t.Error("run-as sentence does not match the platform")
	}
}

// TestSignInPageShowsThisAgentsCommandWithoutTheStatePath: the page needs
// no session, so it names the executable but never the state file.
func TestSignInPageShowsThisAgentsCommandWithoutTheStatePath(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "my agent", "verifyx-agentd")
	h := newHarness(t, options{executable: exe})
	body := h.get("/login").body
	for _, c := range signInCommands(runtime.GOOS, exe, "") {
		if !strings.Contains(body, html.EscapeString(c.Line)) {
			t.Errorf("sign-in page lacks %s line %q", c.Shell, c.Line)
		}
	}
	statePath := filepath.Join(h.stateDir, "state.json")
	for _, leak := range []string{h.stateDir, html.EscapeString(h.stateDir), html.EscapeString(statePath)} {
		if strings.Contains(body, leak) {
			t.Fatalf("sign-in page shows the state path %q", leak)
		}
	}
	if !strings.Contains(body, "--state") || !strings.Contains(body, "VERIFYX_AGENTD_STATE") {
		t.Error("sign-in page does not say how to pass a state file")
	}
	wellFormed(t, "login", body)
}

func TestSupportPageShowsTheFullSignInCommand(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "verifyx-agentd")
	h := newHarnessLoggedIn(t, options{executable: exe})
	body := h.get("/bundle").body
	statePath := filepath.Join(h.stateDir, "state.json")
	for _, c := range signInCommands(runtime.GOOS, exe, statePath) {
		if !strings.Contains(body, html.EscapeString(c.Line)) {
			t.Errorf("support page lacks %s line %q", c.Shell, c.Line)
		}
	}
	wellFormed(t, "bundle", body)
}

func TestHostileExecutablePathIsEscaped(t *testing.T) {
	exe := `/opt/x"><script>alert(1)</script>/verifyx-agentd`
	h := newHarness(t, options{executable: exe})
	login := h.get("/login").body
	h.login()
	support := h.get("/bundle").body
	for name, body := range map[string]string{"login": login, "bundle": support} {
		if strings.Contains(body, "<script") || strings.Contains(body, `x"><`) {
			t.Errorf("%s page did not escape the executable path", name)
		}
		if !strings.Contains(body, "x&#34;&gt;&lt;script&gt;") {
			t.Errorf("%s page does not show the escaped path", name)
		}
		wellFormed(t, name, body)
	}
}
