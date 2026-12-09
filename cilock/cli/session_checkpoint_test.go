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
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	_ "github.com/aflock-ai/rookery/plugins/signers/file"
)

// signAction runs `cilock <args>` offline with a file key as if the enrolled
// agent signed it, and returns the agent-session predicate of the collection,
// or nil when it has none.
func signAction(t *testing.T, key string, args ...string) map[string]any {
	t.Helper()
	return signActionAs(t, func(options.RunOptions) string { return sessionTestPrincipal }, key, args...)
}

// signAttestors are the -a flags signAction passes; nil leaves cilock's
// default set and its detection.
var signAttestors = []string{"-a", "environment"}

// signActionAs is signAction with signer in place of sessionSigner; nil keeps
// the real one, which names no agent for a file key.
func signActionAs(t *testing.T, signer func(options.RunOptions) string, key string, args ...string) map[string]any {
	t.Helper()
	return signActionExit(t, signer, key, true, args...)
}

// signActionExit is signActionAs for an action that succeeds (ok) or whose
// wrapped command fails after the collection is written.
func signActionExit(t *testing.T, signer func(options.RunOptions) string, key string, ok bool, args ...string) map[string]any {
	t.Helper()
	if signer != nil {
		prev := sessionSigner
		sessionSigner = signer
		t.Cleanup(func() { sessionSigner = prev })
	}
	out := filepath.Join(t.TempDir(), "collection.json")
	cmd := New()
	full := append([]string{args[0], "--offline", "--signer-file-key-path", key, "--outfile", out, "--workingdir", t.TempDir()}, append(append([]string{}, signAttestors...), args[1:]...)...)
	cmd.SetArgs(full)
	var stderr bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); ok {
		require.NoError(t, err, stderr.String())
	} else {
		require.Error(t, err, "the wrapped command failed and the action succeeded")
	}
	b, err := os.ReadFile(out) // #nosec G304 -- test temp file
	require.NoError(t, err)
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
		if strings.Contains(a.Type, "/agent-session/") {
			require.Equal(t, "https://aflock.ai/attestations/agent-session/v0.2", a.Type)
			return a.Attestation
		}
	}
	return nil
}

// TestAttestedActionsCarryTheSessionHead: while the agent's session is live,
// each attested action carries the log's head, the second proves continuity
// from the first, and the session id recomputes; with no session, none.
func TestAttestedActionsCarryTheSessionHead(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	require.Nil(t, signAction(t, key, "attest", "--step", "before"), "a record with no session started")

	started, _, err := startHooked(t)
	require.NoError(t, err)
	first := signAction(t, key, "attest", "--step", "first")
	require.NotNil(t, first)
	require.Equal(t, "attest", first["action"])
	require.Equal(t, started.Session, first["session"].(map[string]any)["id"])
	require.Equal(t, float64(2), first["treeHead"].(map[string]any)["size"])
	require.NotContains(t, first, "previous", "a session's first checkpoint names a previous head")

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- test temp file
	require.NoError(t, err)
	_, err = f.WriteString("{\"c\":3}\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	second := signAction(t, key, "run", "--step", "second", "--", "sh", "-c", ":")
	require.NotNil(t, second)
	require.Equal(t, "run", second["action"])
	require.Equal(t, first["treeHead"], second["previous"], "the second checkpoint does not name the first")
	require.Equal(t, float64(3), second["treeHead"].(map[string]any)["size"])
	require.NotEmpty(t, second["consistency"])

	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	require.Nil(t, signAction(t, key, "attest", "--step", "after"), "an ended session was checkpointed")
}

func TestSessionActionFor(t *testing.T) {
	require.Equal(t, "attest", sessionActionFor(options.RunOptions{StepName: "push-tests", SessionAction: actionAttest}))
	require.Equal(t, "run", sessionActionFor(options.RunOptions{StepName: "local-ring"}))
	require.Equal(t, "run", sessionActionFor(options.RunOptions{StepName: "push-metadata"}), "a run named for the push signer is a run")
}

// startHooked starts the session as the SessionStart hook does.
func startHooked(t *testing.T) (sessionReport, string, error) {
	t.Helper()
	dir := os.Getenv("CLAUDE_CONFIG_DIR")
	path := filepath.Join(dir, "projects", "-repo", sessionTestHarness+".jsonl")
	payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `"}`
	return runSession(t, payload, "start", "--hook", "--adapter", "claude-code")
}

// TestAStartByHandCarriesNoCheckpoint: no capture tier names a session started
// by hand, so its actions carry no checkpoint; a hook start then does.
func TestAStartByHandCarriesNoCheckpoint(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	require.Nil(t, signAction(t, key, "attest", "--step", "by-hand"), "a start by hand claimed a capture tier")
	_, _, err = startHooked(t)
	require.NoError(t, err)
	got := signAction(t, key, "attest", "--step", "hooked")
	require.NotNil(t, got)
	require.Equal(t, "hooks", got["capture"].(map[string]any)["tier"])
}

// TestVEXAuthoringIsAnAttest: cilock attest vex is an attest whatever its
// step is named.
func TestVEXAuthoringIsAnAttest(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	out := filepath.Join(t.TempDir(), "vex.json")
	got := signAction(t, key, "attest", "vex", "--step", "push-metadata", "--vex-out", out,
		"--product", "pkg:golang/example.com/mod@v1.2.3", "--vuln", "CVE-2024-12345", "--status", "fixed")
	require.NotNil(t, got)
	require.Equal(t, "attest", got["action"])
}

// TestARunOfTrueIsARun: cilock run -- true is a run, not an attest.
func TestARunOfTrueIsARun(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	got := signAction(t, key, "run", "--step", "smoke", "--", noopCommand)
	require.NotNil(t, got)
	require.Equal(t, "run", got["action"])
}

// TestAFailedRunIsStillSomeonesPrevious: a run whose wrapped command fails
// still signs and writes its collection, so the next action links to it.
func TestAFailedRunIsStillSomeonesPrevious(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	agent := func(options.RunOptions) string { return sessionTestPrincipal }
	failed := signActionExit(t, agent, key, false, "run", "--step", "test", "--", "sh", "-c", "exit 3")
	require.NotNil(t, failed)

	appendLine(t, path, "{\"c\":3}\n")
	next := signAction(t, key, "attest", "--step", "next")
	require.NotNil(t, next)
	require.Equal(t, failed["treeHead"], next["previous"], "the next action does not link to the failed run's signed head")
}

// TestAnUnknownOutcomeStartsANewEpoch: a write that failed may still have
// published the collection, so the next action names no previous and starts
// the next epoch.
func TestAnUnknownOutcomeStartsANewEpoch(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	one, err := buildSessionCheckpoint(sessionTestPrincipal, actionRun)
	require.NoError(t, err)
	one.resolve(collectionWritten)
	appendLine(t, path, "{\"c\":3}\n")
	two, err := buildSessionCheckpoint(sessionTestPrincipal, actionRun)
	require.NoError(t, err)
	require.NotNil(t, two.cp.Previous)
	two.resolve(collectionUnknown)
	appendLine(t, path, "{\"d\":4}\n")
	three, err := buildSessionCheckpoint(sessionTestPrincipal, actionRun)
	require.NoError(t, err)
	defer three.resolve(collectionUnwritten)
	require.Nil(t, three.cp.Previous, "a previous was named across an unknown outcome")
	require.Equal(t, two.cp.Epoch+1, three.cp.Epoch)
}

// TestOverlappingActionsAreCheckpointedOneAtATime: an action that overlaps
// one being signed carries no checkpoint; the next names the signed one, and
// one that was not signed is no one's previous.
func TestOverlappingActionsAreCheckpointedOneAtATime(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	build := func() (pendingCheckpoint, error) {
		return buildSessionCheckpoint(sessionTestPrincipal, actionRun)
	}
	one, err := build()
	require.NoError(t, err)
	appendLine(t, path, "{\"c\":3}\n")
	_, err = build()
	require.ErrorIs(t, err, agentevent.ErrCheckpointBusy, "an overlapping action was checkpointed")
	one.resolve(collectionWritten)

	appendLine(t, path, "{\"d\":4}\n")
	two, err := build()
	require.NoError(t, err)
	require.Equal(t, one.cp.TreeHead, *two.cp.Previous)
	require.NotEmpty(t, two.cp.Consistency)
	two.resolve(collectionUnwritten)

	three, err := build()
	require.NoError(t, err)
	require.Equal(t, one.cp.TreeHead, *three.cp.Previous, "an unsigned checkpoint became previous")
	three.resolve(collectionUnwritten)
}

// TestAPlainRunSchedulesNoUnfilledRecord: with cilock's default attestors
// and detection, a run with no live session signs without agent-session (the
// registry's unfilled attestor is never scheduled), and with one carries it.
func TestAPlainRunSchedulesNoUnfilledRecord(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	prev := signAttestors
	signAttestors = nil
	t.Cleanup(func() { signAttestors = prev })
	key := generateTestKey(t, t.TempDir())
	require.Nil(t, signAction(t, key, "run", "--step", "plain", "--", noopCommand))
	_, _, err := startHooked(t)
	require.NoError(t, err)
	require.NotNil(t, signAction(t, key, "run", "--step", "plain-live", "--", noopCommand))
}

// TestAnotherSignerCarriesNoSession: a live session of the enrolled agent
// does not ride an action a file key signs.
func TestAnotherSignerCarriesNoSession(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	require.Nil(t, signActionAs(t, nil, key, "attest", "--step", "file-key"))
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- test temp file
	require.NoError(t, err)
	_, err = f.WriteString(line)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}
