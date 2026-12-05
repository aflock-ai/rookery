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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	_ "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
	_ "github.com/aflock-ai/rookery/plugins/signers/file"
)

// runAgentEventWith runs `cilock agent event` on payload, signing offline with
// a file key into outfile, and returns stderr.
func runAgentEventWith(t *testing.T, payload, keyPath, outfile string) string {
	t.Helper()
	agentEventRequireAgent = false
	t.Cleanup(func() { agentEventRequireAgent = true })
	agentEventTestFlags = func(inner *cobra.Command) error {
		for k, v := range map[string]string{"offline": "true", "signer-file-key-path": keyPath, "outfile": outfile} {
			if err := inner.Flags().Set(k, v); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { agentEventTestFlags = nil })
	cmd := New()
	cmd.SetArgs([]string{"agent", "event", "--adapter", "claude-code"})
	cmd.SetIn(strings.NewReader(payload))
	var stderr bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&stderr)
	require.NoError(t, cmd.Execute(), "agent event must always exit 0")
	return stderr.String()
}

// checkpointIn decodes the agent-session predicate from a signed collection.
func checkpointIn(t *testing.T, outfile string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(outfile) // #nosec G304 -- test temp file
	require.NoError(t, err, "nothing was signed")
	var env struct {
		Payload string `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(b, &env))
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	require.NoError(t, err)
	var st struct {
		Predicate struct {
			Attestations []struct {
				Type        string         `json:"type"`
				Attestation map[string]any `json:"attestation"`
			} `json:"attestations"`
		} `json:"predicate"`
	}
	require.NoError(t, json.Unmarshal(raw, &st))
	for _, a := range st.Predicate.Attestations {
		if strings.Contains(a.Type, "agent-session") {
			return a.Attestation
		}
	}
	t.Fatalf("no agent-session attestation in %s", raw)
	return nil
}

func TestAgentEventSignsTheMappedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("CILOCK_STATE_DIR", filepath.Join(dir, "state"))
	key := generateTestKey(t, dir)
	harness := "0b9c4a52-3a1e-4d8e-9f00-6a1d2c3b4e5f"

	out := filepath.Join(dir, "start.json")
	stderr := runAgentEventWith(t, `{"session_id":"`+harness+`","hook_event_name":"SessionStart"}`, key, out)
	got := checkpointIn(t, out)
	require.Equal(t, "start", got["checkpoint"], "stderr: %s", stderr)
	sess, _ := got["session"].(map[string]any)
	require.Equal(t, harness, sess["harness"])
	stored, err := (agentevent.Store{Dir: filepath.Join(dir, "state", "agent-sessions"), Agent: agentEventTestPrincipal}).Session(harness)
	require.NoError(t, err)
	require.Equal(t, agentEventTestPrincipal, stored.Agent, "the session is bound to the signer")
	require.Equal(t, agentevent.SessionID(stored.Agent, stored.Node, stored.StartedAt, stored.Nonce), sess["id"])

	// A second event in the same harness session reuses the stored session id.
	out2 := filepath.Join(dir, "stop.json")
	stderr = runAgentEventWith(t, `{"session_id":"`+harness+`","hook_event_name":"Stop"}`, key, out2)
	got2 := checkpointIn(t, out2)
	require.Equal(t, "done-claimed", got2["checkpoint"], "stderr: %s", stderr)
	require.Equal(t, sess["id"], got2["session"].(map[string]any)["id"])
}

func TestAgentEventSigningFailureIsReportedNotFatal(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("CILOCK_STATE_DIR", filepath.Join(dir, "state"))
	out := filepath.Join(dir, "never.json")
	stderr := runAgentEventWith(t, `{"session_id":"0b9c4a52-3a1e-4d8e-9f00-6a1d2c3b4e5f","hook_event_name":"SessionStart"}`,
		filepath.Join(dir, "missing.pem"), out)
	require.Contains(t, stderr, "nothing signed")
	_, err := os.Stat(out)
	require.True(t, os.IsNotExist(err), "a failed signing wrote %s", out)
}

func TestGitHubOriginIsTheURLGitFetchesFrom(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"remote", "add", "origin", "https://github.com/acme/api.git"},
		{"config", "--add", "remote.origin.url", "https://github.com/acme/mirror.git"},
	} {
		// #nosec G204 -- fixed test argv
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	require.Equal(t, "acme/api", gitHubOrigin(context.Background(), dir))
}

func TestAgentEventSignsInThePayloadsDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("CILOCK_STATE_DIR", filepath.Join(dir, "state"))
	key := generateTestKey(t, dir)
	checkoutA := t.TempDir()
	agentEventRequireAgent = false
	t.Cleanup(func() { agentEventRequireAgent = true })
	var seen string
	agentEventTestFlags = func(inner *cobra.Command) error {
		seen = inner.Flags().Lookup("workingdir").Value.String()
		for k, v := range map[string]string{"offline": "true", "signer-file-key-path": key, "outfile": filepath.Join(dir, "out.json")} {
			if err := inner.Flags().Set(k, v); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { agentEventTestFlags = nil })
	cmd := New()
	cmd.SetArgs([]string{"agent", "event", "--adapter", "claude-code"})
	cmd.SetIn(strings.NewReader(`{"session_id":"0b9c4a52-3a1e-4d8e-9f00-6a1d2c3b4e5f","hook_event_name":"SessionStart","cwd":"` + checkoutA + `"}`))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	require.NoError(t, cmd.Execute())
	require.Equal(t, checkoutA, seen, "the collection must be taken in the payload's checkout")
}

func TestAgentEventDirRefusesACwdItCannotUse(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	for _, cwd := range []string{"relative/dir", file, filepath.Join(t.TempDir(), "gone")} {
		_, err := agentEventDir(cwd)
		require.Error(t, err, cwd)
	}
	wd, err := os.Getwd()
	require.NoError(t, err)
	got, err := agentEventDir("")
	require.NoError(t, err)
	require.Equal(t, wd, got)
}

func TestAgentEventNeverSignsWithoutAnEnrolledAgent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("CILOCK_STATE_DIR", filepath.Join(dir, "state"))
	key := generateTestKey(t, dir)
	out := filepath.Join(dir, "out.json")
	agentEventTestFlags = func(inner *cobra.Command) error {
		for k, v := range map[string]string{"offline": "true", "signer-file-key-path": key, "outfile": out} {
			if err := inner.Flags().Set(k, v); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { agentEventTestFlags = nil })
	cmd := New()
	cmd.SetArgs([]string{"agent", "event", "--adapter", "claude-code"})
	cmd.SetIn(strings.NewReader(`{"session_id":"0b9c4a52-3a1e-4d8e-9f00-6a1d2c3b4e5f","hook_event_name":"SessionStart"}`))
	var stderr bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&stderr)
	require.NoError(t, cmd.Execute())
	require.Contains(t, stderr.String(), "no enrolled agent")
	_, err := os.Stat(out)
	require.True(t, os.IsNotExist(err), "a signer other than the agent wrote %s", out)
}

func TestGitHubOriginIgnoresAnInheritedGitDir(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	a, b := t.TempDir(), t.TempDir()
	for dir, url := range map[string]string{a: "https://github.com/acme/a.git", b: "https://github.com/acme/b.git"} {
		for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", url}} {
			// #nosec G204 -- fixed test argv
			c := exec.Command("git", append([]string{"-C", dir}, args...)...)
			c.Env = withoutGitRepoSelection(os.Environ())
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
		}
	}
	t.Setenv("GIT_DIR", filepath.Join(a, ".git"))
	require.Equal(t, "acme/b", gitHubOrigin(context.Background(), b))
}
