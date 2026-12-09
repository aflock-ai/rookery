// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/spf13/cobra"
)

// The client ids `cilock mcp config` knows.
const (
	clientClaude   = "claude"
	clientCodex    = "codex"
	clientGemini   = "gemini"
	clientCopilot  = "copilot"
	clientOpenCode = "opencode"
	clientAmp      = "amp"
	clientQwen     = "qwen"

	// Keys and values the clients' own config entries share.
	mcpKeyType   = "type"
	mcpTypeLocal = "local"
	keyEnabled   = "enabled"
	keyCommand   = "command"
)

const (
	// mcpServerName is what every client calls the server `cilock mcp` is.
	mcpServerName = "cilockd"
	// mcpArg is the subcommand word of the server's own command line, and
	// mcpConfigArg the first word that turns `cilock mcp` into the config printer.
	mcpArg       = "mcp"
	mcpConfigArg = "config"
)

// mcpClient is how one coding agent is told to launch `cilock mcp`. Ran says
// what was run for real: each add command below was run with the vendor's own
// CLI in an empty home directory on 2026-12-07 and the entry it wrote was read
// back (pg15sock, docs/design/planned/cilockd-mcp-socket.md). No client was
// run against a live `cilock mcp`; that is not claimed anywhere.
type mcpClient struct {
	ID, Name string
	// Render is the command to run, or for a client with no add command the
	// file entry to write; argv is the server's command line after `cilock`.
	Render func(argv []string) string
	// File is where Render's output goes, when it is a file entry.
	File string
	// Ran is the whole truth about what was run for real.
	Ran string
}

// mcpConfigGOOS is the OS the printed lines are for: the one this cilock runs
// on, since the line is pasted into that OS's shell. A variable so a test can
// print the other spelling.
var mcpConfigGOOS = runtime.GOOS

// shellArg is s as one argument of the line, for the shell it is pasted into:
// a POSIX shell, or on Windows PowerShell alone. No one spelling serves
// PowerShell and cmd.exe both (cmd.exe expands %VAR% inside any quotes and
// does not read single quotes; PowerShell does not read a backslash before a
// double quote), so a Windows line names PowerShell (#25477).
func shellArg(s string) string {
	if mcpConfigGOOS == goosWindows {
		return powerShellArg(s)
	}
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./-_") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// psSingleQuotes are the characters PowerShell reads as a single quote: the
// ASCII one and the four typographic ones.
const psSingleQuotes = "'\u2018\u2019\u201a\u201b"

// powerShellArg is s as one PowerShell argument. Bare only when PowerShell
// reads it as itself: no sigil ($ @ % `), no array comma, not its own `--`
// end-of-parameters token, a letter first (a leading digit can read as a
// number, `1e5` or `0x10`), and a leading dash only before letters, digits and
// dashes (Windows PowerShell splits `-a.b` and `-a:b` for a program).
// Otherwise single quotes, inside which PowerShell expands nothing, with every
// quote character doubled.
func powerShellArg(s string) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	bare := s != "" && s != "--" && strings.Trim(s, letters+"0123456789+=:./-_") == ""
	switch {
	case bare && s[0] == '-':
		bare = strings.Trim(s, letters+"0123456789-") == ""
	case bare:
		bare = strings.ContainsRune(letters, rune(s[0]))
	}
	if bare {
		return s
	}
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		if strings.ContainsRune(psSingleQuotes, r) {
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

func shellJoin(parts ...string) string {
	q := make([]string, len(parts))
	for i, p := range parts {
		q[i] = shellArg(p)
	}
	return strings.Join(q, " ")
}

// mcpAdd is the start of a client's add command: `<client> mcp add <flags>`.
func mcpAdd(client string, flags ...string) []string {
	return append([]string{client, mcpArg, "add"}, flags...)
}

// addLine renders `<pre> cilockd <post> [--] cilock <argv>`: dashes is whether the
// client wants a `--` before the server's own command (Gemini and Qwen reject
// it, the rest need it for arguments that start with a dash).
func addLine(dashes bool, pre []string, post ...string) func([]string) string {
	return func(argv []string) string {
		parts := append(append(append([]string{}, pre...), mcpServerName), post...)
		if dashes {
			parts = append(parts, "--")
		}
		return shellJoin(append(append(parts, binaryName), argv...)...)
	}
}

// mcpClients are the clients the platform's /mcp page lists as checked.
var mcpClients = []mcpClient{
	{ID: clientClaude, Name: "Claude Code", Ran: "add command run and entry read back (claude 2.1.337, project scope, .mcp.json)",
		Render: addLine(true, mcpAdd(clientClaude, "--scope", "project"))},
	{ID: clientCodex, Name: "Codex", Ran: "add command run and entry read back (codex 0.172.0, user scope, config.toml)",
		Render: addLine(true, mcpAdd(clientCodex))},
	{ID: clientGemini, Name: "Gemini CLI", Ran: "add command run and entry read back (gemini 0.72.1, project scope, .gemini/settings.json)",
		Render: addLine(false, mcpAdd(clientGemini, "-s", "project"))},
	{ID: clientCopilot, Name: "GitHub Copilot CLI", Ran: "add command run and entry read back (copilot 1.0.122, user scope, ~/.copilot/mcp-config.json); it has no project scope for this command",
		Render: addLine(true, mcpAdd(clientCopilot))},
	{ID: clientOpenCode, Name: "OpenCode", File: "opencode.json", Ran: "NOT RUN as an add command: opencode mcp add is interactive only. This entry, written by hand, was read by opencode 1.19.6 (opencode mcp list launched `cilock mcp`)",
		Render: func(a []string) string {
			b, _ := json.MarshalIndent(map[string]any{
				"$schema": "https://opencode.ai/config.json",
				"mcp":     map[string]any{mcpServerName: map[string]any{mcpKeyType: mcpTypeLocal, keyCommand: append([]string{binaryName}, a...), keyEnabled: true}},
			}, "", "  ")
			return string(b)
		}},
	{ID: clientAmp, Name: "Amp", Ran: "add command run and entry read back (amp 0.0.1796, workspace scope, .amp/settings.json)",
		Render: addLine(true, mcpAdd(clientAmp), "--workspace")},
	{ID: clientQwen, Name: "Qwen Code", Ran: "add command run and entry read back (qwen 0.29.6, project scope, .qwen/settings.json)",
		Render: addLine(false, mcpAdd(clientQwen, "-s", "project"))},
}

func mcpClientByID(id string) (mcpClient, bool) {
	for _, c := range mcpClients {
		if c.ID == id {
			return c, true
		}
	}
	return mcpClient{}, false
}

func mcpClientIDs() string {
	ids := make([]string, len(mcpClients))
	for i, c := range mcpClients {
		ids[i] = c.ID
	}
	return strings.Join(ids, ", ")
}

type mcpConfigRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Line    string `json:"line"`
	File    string `json:"file,omitempty"`
	Ran     string `json:"ran"`
	RanReal bool   `json:"ran_real"`
}

func mcpConfigRows(argv []string) []mcpConfigRow {
	rows := make([]mcpConfigRow, len(mcpClients))
	for i, c := range mcpClients {
		rows[i] = mcpConfigRow{ID: c.ID, Name: c.Name, Line: c.Render(argv), File: c.File, Ran: c.Ran, RanReal: !strings.HasPrefix(c.Ran, "NOT RUN")}
	}
	return rows
}

// printMCPConfig is `cilock mcp config [client]`: one client's line, or the
// list. It writes nothing but the answer.
func printMCPConfig(cmd *cobra.Command, args []string, platformURL string, asJSON bool) error {
	if len(args) > 1 {
		return fmt.Errorf("cilock mcp config takes at most one client; one of %s", mcpClientIDs())
	}
	argv := []string{mcpArg}
	if platformURL != "" {
		argv = append(argv, "--platform-url", platformURL)
	}
	rows := mcpConfigRows(argv)
	if len(args) == 1 {
		return printMCPClient(cmd, args[0], argv, rows, asJSON)
	}
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), rows)
	}
	return writeConfigList(cmd.OutOrStdout(), rows)
}

func writeLine(w io.Writer, s string) error {
	_, err := fmt.Fprintln(w, s)
	return err
}

func writeConfigList(w io.Writer, rows []mcpConfigRow) error {
	for _, r := range rows {
		mark := ""
		if !r.RanReal {
			mark = "   (not run as an add command)"
		}
		if _, err := fmt.Fprintf(w, "%-8s %s%s\n", r.ID, r.Name, mark); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w, "\ncilock mcp config <client> prints the line for one.")
	return err
}

// printMCPClient prints one client's line (or its JSON row). A line that was
// not run as written says so on stderr, so stdout stays what can be pasted.
func printMCPClient(cmd *cobra.Command, id string, argv []string, rows []mcpConfigRow, asJSON bool) error {
	c, ok := mcpClientByID(id)
	if !ok {
		return fmt.Errorf("unknown client %q; one of %s", id, mcpClientIDs())
	}
	if asJSON {
		for _, r := range rows {
			if r.ID == c.ID {
				return writeJSON(cmd.OutOrStdout(), r)
			}
		}
	}
	if c.File != "" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "put this in %s in your project (merge it with what is there):\n", c.File)
	}
	if strings.HasPrefix(c.Ran, "NOT RUN") {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "not run as written: "+c.Ran)
	}
	if mcpConfigGOOS == goosWindows && c.File == "" {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "run this line in PowerShell, not cmd.exe: it is quoted for PowerShell")
	}
	if mcpConfigGOOS == goosWindows {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Windows: the vendors' add commands were run on macOS and Linux only; the entry each writes launches `cilock mcp`, which must be on PATH. Install the cilockd service once (one administrator prompt) so it has something to reach: `"+cilockd.WindowsInstallCommand+"`")
	}
	return writeLine(cmd.OutOrStdout(), c.Render(argv))
}
