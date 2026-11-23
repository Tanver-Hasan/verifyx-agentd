package console

import "strings"

// signInCommand is one copy-pasteable line, for one shell, that prints the
// console's address and current one-time code ("console url").
type signInCommand struct {
	Shell string
	Line  string
}

// signInHelp is the sign-in instructions a page shows: the commands for
// this host's platform and who should run them.
type signInHelp struct {
	Commands []signInCommand
	RunAs    string
	// StateHint is set when the commands leave out --state.
	StateHint bool
}

// bareName is used when the agent's own path is unknown.
const bareName = "verifyx-agentd"

// signInCommands returns the "console url" command for goos (runtime.GOOS
// in production), built from the agent's executable path and, when
// statePath is not empty, its state file. An empty executable falls back
// to the bare program name. Windows gets a PowerShell line (call operator,
// quoted) and a Command Prompt line; every other platform gets one POSIX
// shell line in single quotes.
func signInCommands(goos, executable, statePath string) []signInCommand {
	if goos == "windows" {
		ps, cmd := bareName+".exe", bareName+".exe"
		if executable != "" {
			ps, cmd = "& "+quotePowerShell(executable), quoteCmd(executable)
		}
		ps += " console url"
		cmd += " console url"
		if statePath != "" {
			ps += " --state " + quotePowerShell(statePath)
			cmd += " --state " + quoteCmd(statePath)
		}
		return []signInCommand{{Shell: "PowerShell", Line: ps}, {Shell: "Command Prompt", Line: cmd}}
	}
	line := bareName
	if executable != "" {
		line = quotePOSIX(executable)
	}
	line += " console url"
	if statePath != "" {
		line += " --state " + quotePOSIX(statePath)
	}
	return []signInCommand{{Shell: "Shell", Line: line}}
}

// signInRunAs is the sentence under the commands: where and as whom to run
// them.
func signInRunAs(goos string) string {
	if goos == "windows" {
		return "Run it in a terminal on this host, with an account that can read the agent's state folder. " +
			"If the agent runs as SYSTEM or another account, use an elevated PowerShell (Run as administrator)."
	}
	return "Run it in a terminal on this host, as the account that owns the agent's state directory (or as root)."
}

// quotePOSIX quotes s as one word for a POSIX shell, in single quotes. An
// embedded single quote closes the quotes, adds a backslash-escaped quote
// and reopens them. Nothing inside single quotes is expanded.
func quotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// quotePowerShell quotes s as one PowerShell argument. Double quotes are
// used when nothing inside them would be expanded or end the string; else
// single quotes, where every single-quote character (PowerShell also
// treats the typographic ones as quotes) is doubled.
func quotePowerShell(s string) string {
	if !strings.ContainsAny(s, "\"`$“”„") {
		return `"` + s + `"`
	}
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '‘', '’', '‚', '‛':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

// quoteCmd quotes s for Command Prompt: double quotes, inside which & | < >
// ^ and spaces are literal. A Windows path cannot contain a double quote,
// so any that appear are dropped rather than ending the argument early.
func quoteCmd(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, "") + `"`
}
