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
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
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
	for typ, a := range signedAttestations(t, signer, key, ok, args...) {
		if strings.Contains(typ, "/agent-session/") {
			require.Equal(t, "https://aflock.ai/attestations/agent-session/v0.2", typ)
			return a
		}
	}
	return nil
}

// signedAttestations is signActionExit's collection, every attestation by type.
func signedAttestations(t *testing.T, signer func(options.RunOptions) string, key string, ok bool, args ...string) map[string]map[string]any {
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
	got := map[string]map[string]any{}
	for _, a := range st.Predicate.Attestations {
		require.NotContains(t, got, a.Type, "the collection carries %s twice", a.Type)
		got[a.Type] = a.Attestation
	}
	return got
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

// TestAPushCheckpointProvesFromTheAdmittedHead: a push names the platform's
// admitted head, never the local one, and is not built when the log does not
// extend it or the platform cannot be read.
func TestAPushCheckpointProvesFromTheAdmittedHead(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	s, _ := st.Lookup(sessionTestHarness)
	salt := mustHex(t, s.Salt)
	leaves, _, err := agentevent.ReadLeaves(path, salt)
	require.NoError(t, err)
	one := agentevent.HeadOf(leaves[:1])
	fork := agentevent.HeadOf([]agentevent.Hash{{1}})

	for name, c := range map[string]struct {
		head     *agentevent.Head
		rev      uint64
		readErr  error
		previous bool
		fails    bool
	}{
		"no admitted head":           {nil, 0, nil, false, false},
		"an admitted prefix":         {&one, 7, nil, true, false},
		"an admitted fork":           {&fork, 3, nil, false, true},
		"the platform cannot answer": {nil, 0, errors.New("503"), false, true},
	} {
		p, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, "push",
			func(context.Context, string, int) (*agentevent.Head, uint64, error) { return c.head, c.rev, c.readErr }, nil)
		if c.fails {
			require.Error(t, err, name)
			continue
		}
		require.NoError(t, err, name)
		cp := p.cp
		p.resolve(collectionUnwritten)
		require.Equal(t, c.rev, *cp.AdmittedRevision, name)
		require.Equal(t, c.previous, cp.Previous != nil, name)
		if c.previous {
			require.Equal(t, one.Root, cp.Previous.Root, name)
		}
	}
}

// TestFetchAdmittedHeadSpeaksTheHandlerContract: the head is read from
// GET /api/agent-sessions/{session}/epochs/{epoch}/head with the agent's
// bearer, and the revision comes back.
func TestFetchAdmittedHeadSpeaksTheHandlerContract(t *testing.T) {
	root := strings.Repeat("cd", 32)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/agent-sessions/sess-1/epochs/3/head" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"), http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"size":5,"root":"` + root + `","revision":9}`))
	}))
	t.Cleanup(srv.Close)
	prevBearer, prevClient := admittedHeadBearer, admittedHeadClient
	admittedHeadBearer = func(string) (string, error) { return "tok", nil }
	admittedHeadClient = srv.Client()
	t.Cleanup(func() { admittedHeadBearer, admittedHeadClient = prevBearer, prevClient })
	head, rev, err := fetchAdmittedHead(context.Background(), srv.URL, "sess-1", 3)
	require.NoError(t, err)
	require.NotNil(t, head, "the request missed the handler (a 404 reads as no head)")
	require.Equal(t, agentevent.Head{Size: 5, Root: root}, *head)
	require.Equal(t, uint64(9), rev)
}

func TestParseAdmittedHead(t *testing.T) {
	root := strings.Repeat("ab", 32)
	h, rev, err := parseAdmittedHead(404, strings.NewReader(""))
	require.NoError(t, err)
	require.Nil(t, h)
	require.Zero(t, rev)
	h, rev, err = parseAdmittedHead(200, strings.NewReader(`{"size":5,"root":"`+root+`","revision":9}`))
	require.NoError(t, err)
	require.Equal(t, agentevent.Head{Size: 5, Root: root}, *h)
	require.Equal(t, uint64(9), rev)
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"a server error":     {500, ""},
		"an auth refusal":    {403, ""},
		"no revision":        {200, `{"size":5,"root":"` + root + `"}`},
		"no size":            {200, `{"root":"` + root + `","revision":1}`},
		"an uppercase root":  {200, `{"size":5,"root":"` + strings.ToUpper(root) + `","revision":1}`},
		"a short root":       {200, `{"size":5,"root":"abcd","revision":1}`},
		"a body that is not": {200, `not json`},
	} {
		_, _, err := parseAdmittedHead(c.status, strings.NewReader(c.body))
		require.Error(t, err, name)
	}
}

func TestSessionActionFor(t *testing.T) {
	signer := []string{"git", "git-changes", "alps-evidence"}
	require.Equal(t, "push", attestAction(pushSignerStep, signer))
	require.Equal(t, "attest", attestAction("push-tests", signer))
	require.Equal(t, "attest", attestAction(pushSignerStep, []string{"git", "environment"}), "a push-metadata step without the push signer's attestors was taken for a push")
	require.Equal(t, "attest", attestAction(pushSignerStep, []string{"git", "git-changes", "alps-evidence", "sbom"}), "a push-metadata step with another attestor was taken for a push")
	require.Equal(t, "attest", attestAction(pushSignerStep, []string{"git", "git", "git"}), "a repeated attestor was taken for the push signer's set")
	require.Equal(t, "run", sessionActionFor(options.RunOptions{StepName: "local-ring"}))
	require.Equal(t, "run", sessionActionFor(options.RunOptions{StepName: pushSignerStep}), "a run named for the push signer is a run")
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
	got := signAction(t, key, "attest", "vex", "--step", pushSignerStep, "--vex-out", out,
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

// TestAnUnsignedCheckpointIsNoOnesPrevious: a push whose admitted head could
// not be read signs nothing, so the next action proves from the last signed
// checkpoint, not from the head the failed push read.
func TestAnUnsignedCheckpointIsNoOnesPrevious(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	first := signAction(t, key, "attest", "--step", "first")
	require.NotNil(t, first)

	appendLine(t, path, "{\"c\":3}\n")
	_, err = buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionPush,
		func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, errors.New("503") }, nil)
	require.Error(t, err)

	appendLine(t, path, "{\"d\":4}\n")
	next := signAction(t, key, "attest", "--step", "next")
	require.NotNil(t, next)
	require.Equal(t, first["treeHead"], next["previous"], "the next action does not link to the last signed one")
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

// TestOnlyThePushSignersExactSetIsAPush: cilock attest --step push-metadata
// with the push signer's attestors signs a push, and a resolved set that a
// flag or detection widened or narrowed is not the push signer's.
func TestOnlyThePushSignersExactSetIsAPush(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	key := generateTestKey(t, t.TempDir())
	_, _, err := startHooked(t)
	require.NoError(t, err)
	repo := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "x"}} {
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput() // #nosec G204 -- fixed test argv
		require.NoError(t, err, string(out))
	}
	prev, prevFetch := signAttestors, fetchAdmitted
	t.Cleanup(func() { signAttestors, fetchAdmitted = prev, prevFetch })
	fetchAdmitted = func(context.Context, string, string, int) (*agentevent.Head, uint64, error) { return nil, 0, nil }
	signAttestors = []string{"-a", "git", "-a", "git-changes", "-a", "alps-evidence", "--workingdir", repo}
	push := signAction(t, key, "attest", "--step", pushSignerStep)
	require.NotNil(t, push)
	require.Equal(t, "push", push["action"])
	base := signAttestors
	for _, dropped := range []string{"product", "material"} {
		signAttestors = append(append([]string{}, base...), "--no-default-attestor", dropped)
		narrowed := signAction(t, key, "attest", "--step", pushSignerStep)
		require.NotNil(t, narrowed)
		require.Equal(t, "attest", narrowed["action"], "a push-metadata collection without %s signed a push", dropped)
	}

	// cilock attest runs no detection; the guard on the resolved set holds
	// whatever widens it (a flag, or detection on another path).
	resolved := func(names ...string) []attestation.Attestor {
		out := make([]attestation.Attestor, 0, len(names))
		for _, n := range names {
			a, err := attestation.GetAttestor(n)
			require.NoError(t, err, n)
			out = append(out, a)
		}
		return out
	}

	require.True(t, isPushSignerSet(resolved("git", "git-changes", "alps-evidence", "product", "material", "command-run")))
	require.False(t, isPushSignerSet(resolved("git", "git-changes", "alps-evidence", "product", "material", "command-run", "go-build")), "a set widened by detection was taken for the push signer")
	require.False(t, isPushSignerSet(resolved("git", "alps-evidence", "product")), "a narrower set was taken for the push signer")
	require.False(t, isPushSignerSet(resolved("git", "git-changes", "alps-evidence", "material", "command-run")), "a set without product was taken for the push signer")
}

// TestAnUnknownOutcomeStartsANewEpoch: a write that failed may still have
// published the collection, so the next action names no previous and starts
// the next epoch.
func TestAnUnknownOutcomeStartsANewEpoch(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	none := func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, nil }
	one, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, none, nil)
	require.NoError(t, err)
	one.resolve(collectionWritten)
	appendLine(t, path, "{\"c\":3}\n")
	two, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, none, nil)
	require.NoError(t, err)
	require.NotNil(t, two.cp.Previous)
	two.resolve(collectionUnknown)
	appendLine(t, path, "{\"d\":4}\n")
	three, err := buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, none, nil)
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
	none := func(context.Context, string, int) (*agentevent.Head, uint64, error) { return nil, 0, nil }
	build := func() (pendingCheckpoint, error) {
		return buildSessionCheckpoint(context.Background(), sessionTestPrincipal, actionRun, none, nil)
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

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}
