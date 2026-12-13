// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/agentplugin"
	"github.com/stretchr/testify/require"
)

// Fake agent CLIs on PATH. Each records its working directory and argv in
// $FAKE_LOG and answers `mcp get` from a state file, as the real CLIs did on
// 2026-12-10 (claude 2.1.345, codex-cli 0.169.0). `mcp add` writes the state
// the real CLI would then report.
const fakeClaude = `#!/bin/sh
echo "$PWD: claude $*" >> "$FAKE_LOG"
case "$1 $2" in
"mcp get")
  if [ -n "$FAKE_LOOKUP_ERROR" ]; then echo "$FAKE_LOOKUP_ERROR" >&2; exit 1; fi
  if [ "$PWD" = "$FAKE_REPO" ]; then
    if [ "$CLAUDE_CONFIG_DIR" = "$FAKE_CONFIG" ] && [ -f "$FAKE_STATE/claude-local" ]; then cat "$FAKE_STATE/claude-local"; exit 0; fi
    if [ -f "$FAKE_STATE/claude-project" ]; then cat "$FAKE_STATE/claude-project"; exit 0; fi
  fi
  if [ "$CLAUDE_CONFIG_DIR" = "$FAKE_CONFIG" ] && [ -f "$FAKE_STATE/claude-user" ]; then cat "$FAKE_STATE/claude-user"; exit 0; fi
  if [ "$CLAUDE_CONFIG_DIR" = "$FAKE_CONFIG" ] && [ -f "$FAKE_STATE/claude" ]; then cat "$FAKE_STATE/claude"; exit 0; fi
  if [ -f "$FAKE_STATE/claude-broken" ]; then echo "something else went wrong" >&2; exit 1; fi
  echo 'No MCP server named "cilockd". Run ` + "`claude mcp add`" + ` to add one.'
  exit 1;;
"mcp add")
  if [ -f "$FAKE_STATE/claude-$4" ]; then echo 'requested scope already exists' >&2; exit 1; fi
  case "$4" in user) label="User config (available in all your projects)";; project) label="Project config (shared via .mcp.json)";; *) label="$4";; esac
  printf 'cilockd:\n  Scope: %s\n  Status: ok\n  Type: stdio\n  Command: cilock\n  Args: mcp\n\nTo remove this server, run: claude mcp remove cilockd -s %s\n' "$label" "$4" > "$FAKE_STATE/claude-$4"
  exit 0;;
esac
exit 2
`

const fakeCodex = `#!/bin/sh
echo "$PWD: codex $*" >> "$FAKE_LOG"
case "$1 $2" in
"mcp get")
  if [ -n "$FAKE_LOOKUP_ERROR" ]; then echo "$FAKE_LOOKUP_ERROR" >&2; exit 1; fi
  case "$PWD/" in
    "$FAKE_REPO/"*) if [ "$5 $6" != '-c project_root_markers=[]' ] && [ -f "$FAKE_STATE/codex-project" ]; then cat "$FAKE_STATE/codex-project"; exit 0; fi;;
  esac
  if [ -f "$FAKE_STATE/codex" ]; then cat "$FAKE_STATE/codex"; exit 0; fi
  echo "Error: No MCP server named 'cilockd' found." >&2
  exit 1;;
"mcp add")
  cat > "$FAKE_STATE/codex" <<'EOF'
` + codexOurs + `
EOF
  exit 0;;
esac
exit 2
`

const codexOurs = `{"name":"cilockd","enabled":true,"disabled_reason":null,"transport":{"type":"stdio","command":"cilock","args":["mcp"],"env":null,"env_vars":[],"cwd":null},"enabled_tools":null,"disabled_tools":null,"startup_timeout_sec":null,"tool_timeout_sec":null}`

const claudeOurs = "cilockd:\n  Scope: User config (available in all your projects)\n  Status: - Not checked\n  Type: stdio\n  Command: cilock\n  Args: mcp\n\nTo remove this server, run: claude mcp remove cilockd -s user\n"

// fakeAgents is a home, a repository (the working directory) and a PATH that
// holds only the fake CLIs named.
type fakeAgents struct {
	home, repo, state, log string
}

func newFakeAgents(t *testing.T, clis ...string) fakeAgents {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake agent CLIs are POSIX shell scripts")
	}
	root := t.TempDir()
	f := fakeAgents{home: filepath.Join(root, "home"), repo: filepath.Join(root, "repo"), state: filepath.Join(root, "state"), log: filepath.Join(root, "log")}
	bin := filepath.Join(root, "bin")
	for _, d := range []string{f.home, filepath.Join(f.repo, ".git"), f.state, bin} {
		require.NoError(t, os.MkdirAll(d, 0o755))
	}
	scripts := map[string]string{"claude": fakeClaude, "codex": fakeCodex}
	for _, c := range clis {
		require.NoError(t, os.WriteFile(filepath.Join(bin, c), []byte(scripts[c]), 0o755)) //nolint:gosec // an executable test script
	}
	// PATH is bin alone: the fakes, and the one tool they run (cat). No
	// real agent CLI is reachable, whatever this machine has installed.
	catPath, err := exec.LookPath("cat")
	require.NoError(t, err)
	require.NoError(t, os.Symlink(catPath, filepath.Join(bin, "cat")))
	t.Setenv("HOME", f.home)
	t.Setenv("PATH", bin)
	t.Setenv("FAKE_LOG", f.log)
	t.Setenv("FAKE_STATE", f.state)
	t.Chdir(f.repo)
	// The working directory as the process sees it (macOS resolves /var).
	f.repo, err = os.Getwd()
	require.NoError(t, err)
	t.Setenv("FAKE_REPO", f.repo)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, "config"))
	t.Setenv("FAKE_CONFIG", os.Getenv("CLAUDE_CONFIG_DIR"))
	return f
}

func (f fakeAgents) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(f.log)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func (f fakeAgents) setState(t *testing.T, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(f.state, name), []byte(content), 0o644)) //nolint:gosec // test state
}

func TestSkillInstallRegistersTheMCPServerThroughTheAgentCLI(t *testing.T) {
	cases := []struct {
		agent, scope string
		want         []string
	}{
		{"claude", "user", []string{"claude mcp get cilockd", "claude mcp add --scope user cilockd -- cilock mcp"}},
		{"claude", "project", []string{"claude mcp get cilockd", "claude mcp add --scope project cilockd -- cilock mcp"}},
	}
	for _, c := range cases {
		t.Run(c.agent+"/"+c.scope, func(t *testing.T) {
			f := newFakeAgents(t, "claude", "codex")
			out, err := runCilock(t, "skill", "install", "--agent", c.agent, "--scope", c.scope)
			require.NoError(t, err, "%s", out)
			var want []string
			for _, w := range c.want {
				want = append(want, f.repo+": "+w)
			}
			require.Equal(t, want, f.calls(t))
			require.Contains(t, out, "MCP server cilockd for")
			require.Contains(t, out, ": "+string(mcpRegistered))
			// Exists and identical: reported, and nothing is added.
			require.NoError(t, os.Remove(f.log))
			out, err = runCilock(t, "skill", "install", "--agent", c.agent, "--scope", c.scope)
			require.NoError(t, err, "%s", out)
			calls := f.calls(t)
			require.Len(t, calls, 1)
			require.Contains(t, calls[0], " mcp get ")
			require.Contains(t, out, string(mcpUnchanged))
		})
	}
}

func TestSkillInstallUnexpectedLookupDiagnosticRefuses(t *testing.T) {
	for _, agent := range []string{"claude", "codex"} {
		t.Run(agent, func(t *testing.T) {
			f := newFakeAgents(t, agent)
			t.Setenv("FAKE_LOOKUP_ERROR", "No MCP server named another-server; could not read cilockd")
			out, err := runCilock(t, "skill", "install", "--agent", agent, "--scope", "user")
			require.ErrorContains(t, err, "could not ask", out)
			require.Len(t, f.calls(t), 1)
			for _, dir := range []string{".claude", ".agents"} {
				_, statErr := os.Lstat(filepath.Join(f.home, dir, "skills"))
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
		})
	}
}

// Exists and different: the install refuses with the agent's own remove
// command and writes nothing, not the skill and not the server.
func TestSkillInstallRefusesADifferentCilockd(t *testing.T) {
	cases := []struct {
		name, agent, state, file, want string
	}{
		{"claude, other args", "claude", strings.Replace(claudeOurs, "Args: mcp", "Args: mcp --platform-url https://x.example", 1), "claude", "claude mcp remove cilockd -s user"},
		{"claude, an environment", "claude", strings.Replace(claudeOurs, "  Args: mcp\n", "  Args: mcp\n  Environment:\n    A=b\n", 1), "claude", "claude mcp remove cilockd -s user"},
		{"claude, another command", "claude", strings.Replace(claudeOurs, "Command: cilock", "Command: /opt/cilock", 1), "claude", "claude mcp remove cilockd -s user"},
		{"claude, effective project HTTP during user install", "claude", "Scope: Project config (shared via .mcp.json)\nType: http\nURL: https://example.test/mcp\n", "claude", "claude mcp remove cilockd -s project"},
		{"claude, an http server", "claude", "cilockd:\n  Scope: User config (available in all your projects)\n  Status: ok\n  Type: http\n  URL: https://x.example/mcp\n\nTo remove this server, run: claude mcp remove cilockd -s user\n", "claude", "claude mcp remove cilockd -s user"},
		{"codex, another server", "codex", strings.Replace(codexOurs, `"name":"cilockd"`, `"name":"other"`, 1), "codex", "codex mcp remove cilockd"},
		{"codex, other command", "codex", strings.Replace(codexOurs, `"command":"cilock"`, `"command":"/opt/cilock"`, 1), "codex", "codex mcp remove cilockd"},
		{"codex, a tool filter", "codex", strings.Replace(codexOurs, `"enabled_tools":null`, `"enabled_tools":["status"]`, 1), "codex", "codex mcp remove cilockd"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeAgents(t, "claude", "codex")
			f.setState(t, c.file, c.state)
			out, err := runCilock(t, "skill", "install", "--agent", c.agent)
			require.Error(t, err, "%s", out)
			for _, w := range []string{c.want, "--no-mcp", "conflicts", "Nothing was written"} {
				require.ErrorContains(t, err, w)
			}
			for _, call := range f.calls(t) {
				require.NotContains(t, call, " mcp add ")
			}
			for _, d := range []string{filepath.Join(f.home, ".claude", "skills"), filepath.Join(f.home, ".agents", "skills")} {
				_, statErr := os.Lstat(d)
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
			// --no-mcp installs the skill and runs no agent CLI.
			_ = os.Remove(f.log)
			out, err = runCilock(t, "skill", "install", "--agent", c.agent, "--no-mcp")
			require.NoError(t, err, "%s", out)
			require.Empty(t, f.calls(t))
		})
	}
}

// A get that fails for any reason but "no server named" is a refusal, never
// "not registered".
func TestSkillInstallRefusesAnAnswerItCannotRead(t *testing.T) {
	f := newFakeAgents(t, "claude")
	f.setState(t, "claude-broken", "")
	_, err := runCilock(t, "skill", "install", "--agent", "claude")
	require.ErrorContains(t, err, "--no-mcp")
	f.setState(t, "claude", "Scope: Managed config\nType: stdio\nCommand: cilock\nArgs: mcp\n")
	_, err = runCilock(t, "skill", "install", "--agent", "claude")
	require.ErrorContains(t, err, "unrecognized registration scope")
	f.setState(t, "claude", "cilockd:\n  Status: ok\n")
	_, err = runCilock(t, "skill", "install", "--agent", "claude")
	require.ErrorContains(t, err, "--no-mcp")
}

// A missing CLI, an agent with no non-interactive add, Codex at project
// scope, and --dir print what to run and still install the skill.
func TestSkillInstallPrintsTheCommandWhenItCannotRegister(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--agent", "claude"}, "claude mcp add --scope user cilockd -- cilock mcp"},
		{[]string{"--agent", "codex"}, "codex mcp add cilockd -- cilock mcp"},
		{[]string{"--agent", "codex", "--scope", "project"}, "cilock skill install --agent codex --scope user"},
		{[]string{"--agent", "opencode"}, `"cilockd"`},
		{[]string{"--agent", "opencode", "--scope", "project"}, `"cilockd"`},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			f := newFakeAgents(t) // no agent CLI on PATH
			out, err := runCilock(t, append([]string{"skill", "install"}, c.args...)...)
			require.NoError(t, err, "%s", out)
			require.Contains(t, out, string(mcpSkipped))
			require.Contains(t, out, c.want)
			if len(c.args) == 4 && c.args[1] == "codex" {
				require.Contains(t, out, "every project")
				require.NotContains(t, out, "codex mcp add cilockd")
			}
			require.Empty(t, f.calls(t))
		})
	}
	f := newFakeAgents(t, "claude", "codex")
	out, err := runCilock(t, "skill", "install", "--dir", t.TempDir())
	if err != nil || !strings.Contains(out, string(mcpSkipped)) || len(f.calls(t)) != 0 {
		t.Errorf("--dir: err=%v calls=%v\n%s", err, f.calls(t), out)
	}
}

// An identical entry at another scope is not this install's registration:
// a project install over a user-scoped cilockd still adds to the project,
// so teammates get the server with the skill.
func TestSkillInstallAddsAtTheRequestedScope(t *testing.T) {
	f := newFakeAgents(t, "claude")
	f.setState(t, "claude", claudeOurs) // Scope: User config
	out, err := runCilock(t, "skill", "install", "--agent", "claude", "--scope", "project")
	require.NoError(t, err, "%s", out)
	want := []string{f.repo + ": claude mcp get cilockd", f.repo + ": claude mcp get cilockd", f.repo + ": claude mcp add --scope project cilockd -- cilock mcp"}
	require.Equal(t, want, f.calls(t))
	require.Contains(t, out, ": "+string(mcpRegistered))
}

// Claude reports the effective definition (local, project, user in that order).
// A different command or transport at any visible scope is a conflict.
// A matching entry satisfies only the requested scope.
// A client may emit long status details between its registration fields.
func TestClaudeRegistrationReadsPastLongStatus(t *testing.T) {
	out := "Status: " + strings.Repeat("x", 70*1024) + "\n" + claudeOurs
	_, ours, _, err := claudeVerdict([]byte(out), agentplugin.ScopeUser)
	require.NoError(t, err)
	require.True(t, ours)
}

func TestClaudeRegistrationScopeMatrix(t *testing.T) {
	for _, requested := range []agentplugin.Scope{agentplugin.ScopeUser, agentplugin.ScopeProject} {
		for _, existing := range []string{"Local", "Project", "User"} {
			for _, same := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/match=%t", requested, existing, same), func(t *testing.T) {
					out := "Scope: " + existing + " config (effective)\nType: http\n"
					if same {
						out = "Scope: " + existing + " config (effective)\nType: stdio\nCommand: cilock\nArgs: mcp\n"
					}
					elsewhere, ours, remove, err := claudeVerdict([]byte(out), requested)
					require.NoError(t, err)
					require.Equal(t, same, ours)
					require.Equal(t, same && string(requested) != strings.ToLower(existing), elsewhere)
					if !same {
						require.Equal(t, "claude mcp remove cilockd -s "+strings.ToLower(existing), remove)
					}
				})
			}
		}
	}
}

func TestSkillInstallChecksTargetEvenWhenItIsShadowed(t *testing.T) {
	f := newFakeAgents(t, "claude")
	for _, scope := range []string{"user", "project", "user", "project"} {
		out, err := runCilock(t, "skill", "install", "--agent", "claude", "--scope", scope)
		require.NoError(t, err, "%s", out)
	}
	for _, scope := range []string{"user", "project"} {
		_, err := os.Stat(filepath.Join(f.state, "claude-"+scope))
		require.NoError(t, err)
	}
	f.setState(t, "claude-local", strings.Replace(claudeOurs, "User config", "Local config", 1))
	f.setState(t, "claude-project", "Scope: Project config (shared via .mcp.json)\nType: http\n")
	_, err := runCilock(t, "skill", "install", "--agent", "claude", "--scope", "project")
	require.ErrorContains(t, err, "claude mcp remove cilockd -s project")
}

func TestClaudeRegistrationReadsOnlyOneValuePerRegistrationField(t *testing.T) {
	for _, key := range []string{"Type", "Command", "Args", "Scope"} {
		out := claudeOurs + "\n  " + key + ": repeated\n"
		_, _, _, err := claudeVerdict([]byte(out), agentplugin.ScopeUser)
		require.ErrorContains(t, err, "repeated")
	}
	out := strings.Replace(claudeOurs, "  Args: mcp", "  Args: mcp\n  Details:\n    Args: extra", 1)
	_, ours, _, err := claudeVerdict([]byte(out), agentplugin.ScopeUser)
	require.NoError(t, err)
	require.True(t, ours)
}

func TestSkillInstallCodexProjectChecksTheEffectiveRegistration(t *testing.T) {
	f := newFakeAgents(t, "codex")
	plan, err := planSkillMCP(context.Background(), agentplugin.Target{Agent: agentplugin.AgentCodex, Scope: agentplugin.ScopeProject, SkillsDir: filepath.Join(f.repo, ".agents", "skills")})
	require.NoError(t, err)
	require.Equal(t, mcpSkipped, plan.Action)
	require.Nil(t, plan.apply)
	require.Contains(t, plan.Note, "cilock skill install --agent codex --scope user")
	require.NotContains(t, plan.Note, "codex mcp add cilockd")
	f.setState(t, "codex", strings.Replace(codexOurs, `"command":"cilock"`, `"command":"other"`, 1))
	_, err = runCilock(t, "skill", "install", "--agent", "codex", "--scope", "project")
	require.ErrorContains(t, err, "project")
	require.NotContains(t, err.Error(), "codex mcp remove")
	require.NoDirExists(t, filepath.Join(f.repo, ".agents", "skills"))
	f.setState(t, "codex", codexOurs)
	out, err := runCilock(t, "skill", "install", "--agent", "codex", "--scope", "project")
	require.NoError(t, err)
	require.Contains(t, out, string(mcpUnchanged))
	require.Contains(t, out, "Place cilock on the PATH used by Codex")
	for _, line := range f.calls(t) {
		require.NotContains(t, line, "mcp add")
	}
}

func TestSkillInstallCodexUserChecksOutsideTheProject(t *testing.T) {
	for _, tc := range []struct {
		name, project, user string
		action              mcpAction
	}{
		{"new user entry", "", "", mcpRegistered},
		{"project alone", codexOurs, "", mcpRegistered},
		{"same entry at both scopes", codexOurs, codexOurs, mcpUnchanged},
		{"project masks a different user entry", codexOurs, strings.Replace(codexOurs, `"command":"cilock"`, `"command":"other"`, 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAgents(t, "codex")
			t.Setenv("TMPDIR", f.repo)
			if tc.project != "" {
				f.setState(t, "codex-project", tc.project)
			}
			if tc.user != "" {
				f.setState(t, "codex", tc.user)
			}
			args := []string{"skill", "install", "--agent", "codex", "--scope", "user"}
			out, err := runCilock(t, args...)
			calls := f.calls(t)
			require.GreaterOrEqual(t, len(calls), 2)
			require.Equal(t, f.repo+": codex mcp get cilockd --json", calls[0])
			require.NotContains(t, calls[1], f.repo+": ")
			require.True(t, strings.HasSuffix(calls[1], ": codex mcp get cilockd --json -c project_root_markers=[]"), calls[1])
			if tc.action == "" {
				require.ErrorContains(t, err, "conflict")
				require.Len(t, calls, 2)
				require.NoDirExists(t, filepath.Join(f.home, ".agents", "skills"))
				return
			}
			require.NoError(t, err)
			require.Contains(t, out, ": "+string(tc.action))
			data, err := os.ReadFile(filepath.Join(f.state, "codex"))
			require.NoError(t, err)
			require.JSONEq(t, codexOurs, string(data))
			if tc.action == mcpRegistered {
				require.Equal(t, []string{f.repo + ": codex mcp add cilockd -- cilock mcp"}, calls[2:])
			} else {
				require.Len(t, calls, 2)
			}
			require.NoError(t, os.Remove(f.log))
			out, err = runCilock(t, args...)
			require.NoError(t, err)
			require.Contains(t, out, string(mcpUnchanged))
			require.Len(t, f.calls(t), 2)
		})
	}
}

func TestSkillInstallCodexConflictGuidanceUsesTheKnownScope(t *testing.T) {
	for _, scope := range []string{"project", "user"} {
		for _, user := range []string{"missing", "working"} {
			t.Run(scope+"/"+user, func(t *testing.T) {
				f := newFakeAgents(t, "codex")
				t.Setenv("TMPDIR", f.repo)
				f.setState(t, "codex-project", strings.Replace(codexOurs, `"command":"cilock"`, `"command":"other"`, 1))
				if user == "working" {
					f.setState(t, "codex", codexOurs)
				}
				_, err := runCilock(t, "skill", "install", "--agent", "codex", "--scope", scope)
				require.ErrorContains(t, err, "project")
				require.NotContains(t, err.Error(), "codex mcp remove")
				require.ErrorContains(t, err, "--no-mcp")
				require.ErrorContains(t, err, "Nothing was written")
				for _, call := range f.calls(t) {
					require.Contains(t, call, "mcp get")
				}
			})
		}
	}
}
