// jade:ring local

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
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// commandEnvRun runs the real `cilock run` over `sh` in a fresh repository
// holding one untracked file, hidden.txt, with a git configuration under
// xdg/ that would hide it from `git status`. ownXDG puts XDG_CONFIG_HOME in
// cilock's own environment; commandEnv is given as CILOCK_COMMAND_ENV. It
// returns what the command saw and the git and environment attestations.
func commandEnvRun(t *testing.T, ownXDG bool, commandEnv map[string]string) (seen string, gitStatus map[string]any, gitTool string, envVars map[string]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	dir := t.TempDir()
	key := generateTestKey(t, dir)
	repo := filepath.Join(dir, "repo")
	require.NoError(t, os.Mkdir(repo, 0o755))
	for _, a := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "one"}} {
		cmd := exec.Command("git", append([]string{"-C", repo}, a...)...) // #nosec G204 -- a test repository
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	require.NoError(t, os.WriteFile(filepath.Join(repo, "hidden.txt"), []byte("x"), 0o600))
	xdg := filepath.Join(dir, "xdg")
	require.NoError(t, os.MkdirAll(filepath.Join(xdg, "git"), 0o755))
	ignore := filepath.Join(xdg, "ignore")
	require.NoError(t, os.WriteFile(ignore, []byte("hidden.txt\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(xdg, "git", "config"), []byte("[core]\n\texcludesFile = "+ignore+"\n"), 0o600))
	for k, v := range commandEnv {
		commandEnv[k] = strings.ReplaceAll(v, "@XDG@", xdg)
	}

	// git reads $XDG_CONFIG_HOME/git/config only when no GIT_CONFIG_GLOBAL names another.
	t.Setenv("GIT_CONFIG_GLOBAL", "")
	require.NoError(t, os.Unsetenv("GIT_CONFIG_GLOBAL"))
	t.Setenv("XDG_CONFIG_HOME", "")
	require.NoError(t, os.Unsetenv("XDG_CONFIG_HOME"))
	if ownXDG {
		t.Setenv("XDG_CONFIG_HOME", xdg)
	}
	if commandEnv != nil {
		raw, err := json.Marshal(commandEnv)
		require.NoError(t, err)
		t.Setenv(commandEnvVar, string(raw))
	}
	t.Chdir(repo)
	out, seenFile := filepath.Join(dir, "collection.json"), filepath.Join(dir, "seen")
	require.NoError(t, executeCmd("run", "--offline", "--signer-file-key-path", key, "--step", "unit", "--outfile", out,
		"-a", "git", "-a", "environment", "--env-capture-allowlist", "XDG_CONFIG_HOME,CMD_ONLY,"+commandEnvVar,
		"--", "sh", "-c", `printf '%s|%s' "$XDG_CONFIG_HOME" "$CMD_ONLY" > "$1"`, "sh", seenFile))
	_, still := os.LookupEnv(commandEnvVar)
	require.False(t, still, "cilock run leaves %s in its own environment", commandEnvVar)

	b, err := os.ReadFile(seenFile) // #nosec G304 -- the test's own file
	require.NoError(t, err)
	raw, err := os.ReadFile(out) // #nosec G304 -- the test's own file
	require.NoError(t, err)
	var envelope struct {
		Payload string `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(raw, &envelope))
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	require.NoError(t, err)
	var st struct {
		Predicate struct {
			Attestations []struct {
				Type        string          `json:"type"`
				Attestation json.RawMessage `json:"attestation"`
			} `json:"attestations"`
		} `json:"predicate"`
	}
	require.NoError(t, json.Unmarshal(payload, &st))
	for _, a := range st.Predicate.Attestations {
		switch {
		case strings.Contains(a.Type, "/git/"):
			var g struct {
				Status  map[string]any `json:"status"`
				GitTool string         `json:"gittool"`
			}
			require.NoError(t, json.Unmarshal(a.Attestation, &g))
			gitStatus, gitTool = g.Status, g.GitTool
		case strings.Contains(a.Type, "/environment/"):
			var e struct {
				Variables map[string]string `json:"variables"`
			}
			require.NoError(t, json.Unmarshal(a.Attestation, &e))
			envVars = e.Variables
		}
	}
	return string(b), gitStatus, gitTool, envVars
}

// The control: XDG_CONFIG_HOME in cilock's own environment does change what
// the git attestor records, which is why a request's env must not reach it.
func TestCommandEnvControlOwnXDGHidesAFileFromGitStatus(t *testing.T) {
	_, status, tool, _ := commandEnvRun(t, true, nil)
	if tool != "go-git+git-bin" {
		t.Skipf("the git attestor used %q, which reads no git configuration", tool)
	}
	require.NotContains(t, status, "hidden.txt", "the control: cilock's own XDG_CONFIG_HOME hides the file")
}

// #25802: CILOCK_COMMAND_ENV reaches the wrapped command and nothing else.
// The git attestor still records the file the command's XDG_CONFIG_HOME
// would hide, the environment attestation records neither variable nor the
// carrier, and cilock removes the carrier from its own environment.
func TestCommandEnvReachesOnlyTheCommandThroughCilockRun(t *testing.T) {
	seen, status, _, vars := commandEnvRun(t, false, map[string]string{"XDG_CONFIG_HOME": "@XDG@", "CMD_ONLY": "child"})
	require.True(t, strings.HasSuffix(seen, "|child") && strings.HasSuffix(strings.TrimSuffix(seen, "|child"), "/xdg"),
		"the command sees both variables: %q", seen)
	require.Contains(t, status, "hidden.txt", "the git attestor's facts are unchanged by the command's XDG_CONFIG_HOME")
	for _, n := range []string{"XDG_CONFIG_HOME", "CMD_ONLY", commandEnvVar} {
		require.NotContains(t, vars, n, "the environment attestation records %s", n)
	}
}

// A carrier that is not an object of settable variables refuses the run
// rather than running the command without what was asked.
func TestTakeCommandEnvRefusesWhatItCannotSet(t *testing.T) {
	for name, raw := range map[string]string{
		"not json": "XDG_CONFIG_HOME=/x", "an array": `["A"]`, "null": "null", "a number value": `{"A":1}`,
		"an empty name": `{"":"x"}`, "an = in the name": `{"A=B":"x"}`, "a NUL in the value": `{"A":"x\u0000y"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(commandEnvVar, raw)
			_, err := takeCommandEnv(true)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "/x", "the error does not echo a value")
			_, still := os.LookupEnv(commandEnvVar)
			require.False(t, still, "a refused carrier is still removed")
		})
	}
	t.Setenv(commandEnvVar, `{"A":"x"}`)
	_, err := takeCommandEnv(false)
	require.Error(t, err, "a carrier with no command to receive it")
}
