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

// jade:ring local

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

func runMCPConfig(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	cmd := MCPCmd()
	var out, errb bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs(append([]string{"config"}, args...))
	err := cmd.Execute()
	return out.String(), errb.String(), err
}

// The exact line for each client the /mcp page lists as checked. Each add
// command was run with the vendor's CLI in an empty home and the entry read
// back (mcp_config.go mcpClient.Ran); a change to a line is a change to what
// was run, so it is a change here.
func TestMCPConfigPrintsTheLinePerClient(t *testing.T) {
	want := map[string]string{
		"claude":  "claude mcp add --scope project cilockd -- cilock mcp",
		"codex":   "codex mcp add cilockd -- cilock mcp",
		"gemini":  "gemini mcp add -s project cilockd cilock mcp",
		"copilot": "copilot mcp add cilockd -- cilock mcp",
		"amp":     "amp mcp add cilockd --workspace -- cilock mcp",
		"qwen":    "qwen mcp add -s project cilockd cilock mcp",
	}
	for id, line := range want {
		out, _, err := runMCPConfig(t, id)
		if err != nil || strings.TrimSpace(out) != line {
			t.Errorf("%s: %q, %v; want %q", id, out, err, line)
		}
	}
	out, errOut, err := runMCPConfig(t, "opencode")
	var cfg struct {
		MCP map[string]struct {
			Type    string   `json:"type"`
			Command []string `json:"command"`
			Enabled bool     `json:"enabled"`
		} `json:"mcp"`
	}
	if err != nil || json.Unmarshal([]byte(out), &cfg) != nil || cfg.MCP["cilockd"].Type != "local" ||
		strings.Join(cfg.MCP["cilockd"].Command, " ") != "cilock mcp" || !cfg.MCP["cilockd"].Enabled {
		t.Fatalf("opencode: %q, %v", out, err)
	}
	if !strings.Contains(errOut, "opencode.json") || !strings.Contains(errOut, "NOT RUN") {
		t.Errorf("opencode's note on stderr: %q", errOut)
	}
}

func TestMCPConfigNamesThePlatformWhenItIsNotTheDefault(t *testing.T) {
	out, _, err := runMCPConfig(t, "claude", "--platform-url", "https://p.example")
	if err != nil || strings.TrimSpace(out) != "claude mcp add --scope project cilockd -- cilock mcp --platform-url https://p.example" {
		t.Fatalf("%q, %v", out, err)
	}
	out, _, _ = runMCPConfig(t, "gemini", "--platform-url", "https://p.example")
	if strings.TrimSpace(out) != "gemini mcp add -s project cilockd cilock mcp --platform-url https://p.example" {
		t.Fatalf("%q", out)
	}
	// A value the shell would split or expand is quoted, never pasted raw.
	out, _, _ = runMCPConfig(t, "codex", "--platform-url", "https://p.example/a b;$(x)")
	if !strings.Contains(out, `'https://p.example/a b;$(x)'`) {
		t.Fatalf("unquoted: %q", out)
	}
	out, _, _ = runMCPConfig(t, "opencode", "--platform-url", "https://p.example")
	if !strings.Contains(out, `"--platform-url"`) {
		t.Fatalf("opencode lost the platform: %q", out)
	}
}

func TestMCPConfigListsAndRefuses(t *testing.T) {
	out, _, err := runMCPConfig(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range mcpClients {
		if !strings.Contains(out, c.ID) {
			t.Errorf("list lacks %s: %q", c.ID, out)
		}
	}
	if !strings.Contains(out, "(not run as an add command)") {
		t.Errorf("the list hides what was not run: %q", out)
	}
	if _, _, err := runMCPConfig(t, "emacs"); err == nil || !strings.Contains(err.Error(), "claude") {
		t.Errorf("unknown client: %v, want a refusal listing the known ones", err)
	}
	var rows []mcpConfigRow
	jsonOut, _, err := runMCPConfig(t, "--json")
	if err != nil || json.Unmarshal([]byte(jsonOut), &rows) != nil || len(rows) != len(mcpClients) {
		t.Fatalf("--json: %v %q", err, jsonOut)
	}
	for _, r := range rows {
		if r.Ran == "" || r.Line == "" || r.RanReal == strings.HasPrefix(r.Ran, "NOT RUN") {
			t.Errorf("row %+v does not say what was run", r)
		}
	}
}

// With nobody enrolled the token source says so, in the words of the other
// agent commands, and mints nothing.
func TestAgentMCPTokenSourceWithNoEnrolledAgent(t *testing.T) {
	state, err := filepath.EvalSymlinks(t.TempDir()) // macOS's /var is itself a link
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CILOCK_STATE_DIR", state)
	t.Setenv("HOME", t.TempDir())
	_, err = agentMCPTokenSource("https://platform.example")(t.Context())
	if err == nil || !errors.Is(err, errNoAgent) {
		t.Fatalf("err %v, want errNoAgent", err)
	}
}

// On Windows the printed line is for PowerShell, the one shell it names: a
// value that needs quoting gets PowerShell's single quotes, and stderr says to
// run it in PowerShell and what the vendors' add commands were and were not
// run on (#25477).
func TestMCPConfigPrintsWindowsLines(t *testing.T) {
	old := mcpConfigGOOS
	t.Cleanup(func() { mcpConfigGOOS = old })
	argv := []string{"mcp", "--platform-url", "https://plat form.example"}
	for _, c := range mcpClients {
		mcpConfigGOOS = "linux"
		unix := c.Render(argv)
		mcpConfigGOOS = goosWindows
		win := c.Render(argv)
		if c.File != "" {
			if win != unix {
				t.Errorf("%s: a JSON entry differs by OS: %q vs %q", c.ID, win, unix)
			}
			continue
		}
		if !strings.Contains(unix, "'https://plat form.example'") || !strings.Contains(win, "'https://plat form.example'") || strings.Contains(win, `"`) {
			t.Errorf("%s: unix %q, windows %q", c.ID, unix, win)
		}
		if !strings.Contains(win, " cilock mcp --platform-url ") || !strings.HasPrefix(win, c.ID+" mcp add ") {
			t.Errorf("%s: windows line %q does not launch `cilock mcp`", c.ID, win)
		}
	}
	mcpConfigGOOS = goosWindows
	cmd := MCPCmd()
	var out, errb strings.Builder
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{"config", "claude"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "claude mcp add --scope project cilockd '--' cilock mcp" {
		t.Errorf("claude on Windows: %q", got)
	}
	for _, must := range []string{"in PowerShell, not cmd.exe", "macOS and Linux only", "administrator prompt", "daemon install"} {
		if !strings.Contains(errb.String(), must) {
			t.Errorf("the Windows note %q lacks %q", errb.String(), must)
		}
	}
}

// psHostile are values that change meaning in PowerShell or cmd.exe when
// written bare or in the wrong quotes.
var psHostile = []string{
	"https://plat form.example", "https://x.example/%CD%80", "$env:PATH", "a`b", "%CD%", "a'b",
	"a\u2019b", "\u2018q\u2019", "@x", "a,b", "--", "-foo.bar", "-a:b", "a;b", "a|b", "(x)", "{x}",
	"#x", `a"b`, "1e5", "0x10", "./x", `C:\$metadata\it's`, "", "x&y", "<x>", "plain", "--scope", "https://p.example",
}

// psReadArgs is how PowerShell reads the arguments of a command line made of
// bare words and single-quoted strings, the two forms powerShellArg writes:
// a quote character opens a literal that a lone quote closes and a doubled
// one escapes; a bare word ends at a space.
func psReadArgs(t *testing.T, line string) []string {
	t.Helper()
	var args []string
	rs := []rune(line)
	isQ := func(r rune) bool { return strings.ContainsRune(psSingleQuotes, r) }
	for i := 0; i < len(rs); {
		switch {
		case rs[i] == ' ':
			i++
		case isQ(rs[i]):
			var b strings.Builder
			i++
			for ; ; i++ {
				if i >= len(rs) {
					t.Fatalf("unterminated quote in %q", line)
				}
				if isQ(rs[i]) {
					if i+1 < len(rs) && isQ(rs[i+1]) {
						b.WriteRune(rs[i])
						i++
						continue
					}
					i++
					break
				}
				b.WriteRune(rs[i])
			}
			args = append(args, b.String())
		default:
			j := i
			for j < len(rs) && rs[j] != ' ' {
				j++
			}
			args = append(args, string(rs[i:j]))
			i = j
		}
	}
	return args
}

// Every hostile value comes back as itself when PowerShell reads the line,
// and a bare one holds no character PowerShell or cmd.exe would read as
// syntax.
func TestPowerShellArgPreservesEveryValue(t *testing.T) {
	for _, v := range psHostile {
		q := powerShellArg(v)
		got := psReadArgs(t, q)
		if len(got) != 1 || got[0] != v {
			t.Errorf("%q written %s reads back %q", v, q, got)
		}
		first := []rune(q + " ")[0]
		if !strings.ContainsRune(psSingleQuotes, first) && (strings.ContainsAny(q, "$@%`,;|&(){}#<>\"'") || q == "--" ||
			(first != '-' && !unicode.IsLetter(first)) || (first == '-' && strings.ContainsAny(q, ".:"))) {
			t.Errorf("%q is written bare as %s", v, q)
		}
	}
	old := mcpConfigGOOS
	t.Cleanup(func() { mcpConfigGOOS = old })
	mcpConfigGOOS = goosWindows
	if got := psReadArgs(t, shellJoin(psHostile...)); strings.Join(got, "\x00") != strings.Join(psHostile, "\x00") {
		t.Errorf("the joined line reads back %q", got)
	}
}
