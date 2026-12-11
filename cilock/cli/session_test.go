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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/stretchr/testify/require"
)

const (
	sessionTestHarness   = "00000000-0000-4000-8000-0000000000c1"
	sessionTestPrincipal = "spiffe://cilock.test/tenant/00000000-0000-4000-8000-000000000001/agent/00000000-0000-4000-8000-000000000002"
)

// sessionEnv isolates the session store and Claude Code's directory, enrolls
// principal (or none), and returns the transcript path.
func sessionEnv(t *testing.T, principal string) string {
	t.Helper()
	cfg := t.TempDir()
	// the state directory must not traverse a symlink, and on macOS the temp
	// directory is under /var, itself a link to /private/var
	state := t.TempDir()
	if real, err := filepath.EvalSymlinks(state); err == nil {
		state = real
	}
	t.Setenv("CILOCK_STATE_DIR", state)
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	t.Setenv("CLAUDE_CODE_SESSION_ID", sessionTestHarness)
	t.Setenv("CODEX_THREAD_ID", "")
	t.Setenv("CILOCK_SESSION_ID", "")
	prev := sessionPrincipal
	sessionPrincipal = func(string) (string, error) {
		if principal == "" {
			return "", errors.New("no agent enrolled")
		}
		return principal, nil
	}
	t.Cleanup(func() { sessionPrincipal = prev })
	path := filepath.Join(cfg, "projects", "-repo", sessionTestHarness+".jsonl")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("{\"a\":1}\n{\"b\":2}\n"), 0o600))
	return path
}

func runSession(t *testing.T, stdin string, args ...string) (sessionReport, string, error) {
	t.Helper()
	cmd := New()
	cmd.SetArgs(append([]string{"session"}, args...))
	cmd.SetIn(strings.NewReader(stdin))
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	err := cmd.Execute()
	var r sessionReport
	if err == nil && out.Len() > 0 {
		require.NoError(t, json.Unmarshal(out.Bytes(), &r), out.String())
	}
	return r, errOut.String(), err
}

func TestSessionStartCurrentEnd(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	started, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	require.Equal(t, sessionTestPrincipal, started.Agent)
	require.Equal(t, "claude-code", started.Harness)
	require.Equal(t, sessionTestHarness, started.HarnessSession)
	require.Equal(t, uint64(2), started.TreeHead.Size)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- test temp file
	require.NoError(t, err)
	_, err = f.WriteString("{\"c\":3}\n{\"partial\":")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	cur, _, err := runSession(t, "", "current")
	require.NoError(t, err)
	require.Equal(t, started.Session, cur.Session, "current found another session")
	require.Equal(t, uint64(3), cur.TreeHead.Size, "a partial line counted, or a new line did not")
	require.Equal(t, 0, cur.Epoch)

	again, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	require.Equal(t, started.Session, again.Session, "a second start minted a second session")

	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "an ended session is still current")

	resumed, _, err := runSession(t, "", "start")
	require.NoError(t, err, "a start after the end (a resume) did not reopen the session")
	require.Equal(t, started.Session, resumed.Session, "a resume minted a second session")
	_, _, err = runSession(t, "", "current")
	require.NoError(t, err, "a resumed session is not current")
}

func TestSessionStartFromAHookPayload(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	t.Setenv("CLAUDE_CODE_SESSION_ID", "")
	payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `","hook_event_name":"SessionStart","source":"startup"}`
	r, stderr, err := runSession(t, payload, "start", "--hook", "--adapter", "claude-code")
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.Equal(t, uint64(2), r.TreeHead.Size)
}

// TestASessionHookNeverStopsTheAgent: under --hook every failure exits 0 with
// one line on stderr, and nothing is minted for a human or a missing agent.
func TestASessionHookNeverStopsTheAgent(t *testing.T) {
	sessionEnv(t, "")
	for name, c := range map[string]struct{ stdin string }{
		"no enrolled agent":  {`{"session_id":"` + sessionTestHarness + `"}`},
		"a payload not JSON": {`not json`},
	} {
		_, stderr, err := runSession(t, c.stdin, "start", "--hook", "--adapter", "claude-code")
		require.NoError(t, err, name)
		require.Contains(t, stderr, "the agent is not blocked", name)
	}
	_, _, err := runSession(t, "", "start")
	require.Error(t, err, "a session was started with no enrolled agent")
	entries, _ := os.ReadDir(filepath.Join(os.Getenv("CILOCK_STATE_DIR"), "agent-sessions"))
	for _, e := range entries {
		require.False(t, strings.HasSuffix(e.Name(), ".json"), "a session was minted: %s", e.Name())
	}
}

// TestAHookNamingAnotherFileStartsNothing: an enrolled agent's hook whose
// payload names a transcript outside the harness's directory starts nothing
// and says why.
func TestAHookNamingAnotherFileStartsNothing(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"/etc/passwd"}`
	_, stderr, err := runSession(t, payload, "start", "--hook", "--adapter", "claude-code")
	require.NoError(t, err)
	require.Contains(t, stderr, "transcript /etc/passwd")
	require.Contains(t, stderr, "the agent is not blocked")
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "a hook naming another file started a session")
}

// TestSessionCurrentRefusesAnAmbiguousHarness: a Codex session started inside
// a Claude Code one inherits the parent's CILOCK_SESSION_ID and both harness
// ids; current names neither session rather than the parent's.
func TestSessionCurrentRefusesAnAmbiguousHarness(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	parent, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	t.Setenv("CILOCK_SESSION_ID", parent.Session)
	t.Setenv("CODEX_THREAD_ID", "00000000-0000-4000-8000-0000000000c2")
	// No ancestor is a harness binary, so nothing decides between the two.
	withProcessTree(t, procTree{os.Getpid(): {9, "/opt/cilock"}, 9: {1, "/bin/sh"}, 1: {0, "/sbin/init"}})
	got, _, err := runSession(t, "", "current")
	require.Error(t, err, "current named %q for a process two harnesses claim", got.Session)
}

// A Codex session started inside Claude Code inherits CLAUDE_CODE_SESSION_ID.
// The nearest harness ancestor decides: under codex the codex thread, which
// has no record, names no live session; under claude the claude session does.
func TestSessionCurrentFollowsTheNearestHarnessAncestor(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	parent, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	t.Setenv("CODEX_THREAD_ID", "00000000-0000-4000-8000-0000000000c2")
	self := os.Getpid()

	withProcessTree(t, procTree{self: {9, "/opt/cilock"}, 9: {8, "/usr/local/bin/codex"}, 8: {1, "/usr/local/bin/claude"}, 1: {0, "/sbin/init"}})
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "the codex thread has no session record, so the outer claude session must not be named")

	withProcessTree(t, procTree{self: {9, "/opt/cilock"}, 9: {8, "/usr/local/bin/claude"}, 8: {1, "/usr/local/bin/codex"}, 1: {0, "/sbin/init"}})
	got, _, err := runSession(t, "", "current")
	require.NoError(t, err)
	require.Equal(t, parent.Session, got.Session)
}

func TestAnAdapterTheEnvironmentDoesNotNameIsRefused(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := runSession(t, "", "start", "--adapter", "codex")
	require.Error(t, err, "a Claude Code session id was taken for Codex")
	require.Equal(t, exitUsage, exitCodeFor(err))
}

// TestALateEndDoesNotCloseAResumedSession: an end that began before a resume
// opened the session again closes nothing; a later end closes it.
func TestALateEndDoesNotCloseAResumedSession(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	sentBeforeResume := time.Now().Add(-time.Millisecond)
	_, _, err = runSession(t, "", "start")
	require.NoError(t, err, "the resume")

	prev := sessionNow
	sessionNow = func() time.Time { return sentBeforeResume }
	_, _, err = runSession(t, "", "end")
	sessionNow = prev
	require.Error(t, err, "a late end succeeded")
	_, _, err = runSession(t, "", "current")
	require.NoError(t, err, "a late end closed the resumed session")

	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "an end after the resume did not close it")
}

// resumingReader runs a resume the first time the end reads its payload, as
// a resume landing while a late end hook is still reading stdin.
type resumingReader struct {
	t       *testing.T
	payload *strings.Reader
	resumed bool
}

func (r *resumingReader) Read(p []byte) (int, error) {
	if !r.resumed {
		r.resumed = true
		_, _, err := runSession(r.t, "", "start")
		require.NoError(r.t, err, "the resume")
	}
	return r.payload.Read(p)
}

// TestAnEndWhosePayloadArrivesAfterAResumeIsStale: the end's time is taken
// before its payload is read, so a resume during the read makes it stale.
func TestAnEndWhosePayloadArrivesAfterAResumeIsStale(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	// The session is still open when the end begins: the resume lands while
	// the end reads its payload, as a SessionStart racing a late SessionEnd.

	cmd := New()
	cmd.SetArgs([]string{"session", "end", "--hook", "--adapter", "claude-code"})
	cmd.SetIn(&resumingReader{t: t, payload: strings.NewReader(`{"session_id":"` + sessionTestHarness + `"}`)})
	var stderr bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&stderr)
	require.NoError(t, cmd.Execute())
	require.Contains(t, stderr.String(), "earlier opening", "a stale end was not refused")
	_, _, err = runSession(t, "", "current")
	require.NoError(t, err, "a stale end closed the resumed session")
}

func TestAnEndNamingAnotherAdapterClosesNothing(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "end", "--adapter", "codex", "--harness-session", sessionTestHarness)
	require.Error(t, err)
	_, _, err = runSession(t, "", "current")
	require.NoError(t, err, "an end naming another adapter closed the session")
}

// TestAnEndThatBeganDuringAResumeCloses: an end hook that began after a start
// began (while the start was still reading the transcript) is for that
// opening, and closes it.
func TestAnEndThatBeganDuringAResumeCloses(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	t0 := time.Now()
	prev := sessionNow
	t.Cleanup(func() { sessionNow = prev })
	sessionNow = func() time.Time { return t0 }
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	sessionNow = func() time.Time { return t0.Add(time.Microsecond) }
	_, _, err = runSession(t, "", "end")
	require.NoError(t, err, "an end that began after the start began was refused")
	sessionNow = prev
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "the end left the session live")
}

// TestAStartThatBeganBeforeAnEndReopensNothing: a start hook that began
// before an end closed the session (its payload was late) leaves it ended.
func TestAStartThatBeganBeforeAnEndReopensNothing(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	t0 := time.Now()
	prev := sessionNow
	t.Cleanup(func() { sessionNow = prev })
	sessionNow = func() time.Time { return t0 }
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	sessionNow = func() time.Time { return t0.Add(2 * time.Microsecond) }
	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	sessionNow = func() time.Time { return t0.Add(time.Microsecond) }
	_, _, err = runSession(t, "", "start")
	require.Error(t, err, "a start that began before the end reopened the session")
	sessionNow = prev
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "the session is live after a stale start")
	_, _, err = runSession(t, "", "start")
	require.NoError(t, err, "a start after the end did not resume")
}

func TestCurrentRefusesAnAdapterTheSessionIsNot(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "current", "--adapter", "codex", "--harness-session", sessionTestHarness)
	require.Error(t, err)
}

// TestAStartBeforeTheTranscriptExists: Claude Code fires SessionStart before
// it writes the transcript; the session starts with an empty head and current
// reads the transcript once it is written.
func TestAStartBeforeTheTranscriptExists(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	require.NoError(t, os.Remove(path))
	payload := `{"session_id":"` + sessionTestHarness + `","transcript_path":"` + path + `"}`
	r, stderr, err := runSession(t, payload, "start", "--hook", "--adapter", "claude-code")
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.Equal(t, uint64(0), r.TreeHead.Size)
	empty, _, err := runSession(t, "", "current")
	require.NoError(t, err, "a session whose transcript is not written yet is not current")
	require.Equal(t, uint64(0), empty.TreeHead.Size)
	require.NoError(t, os.WriteFile(path, []byte("{}\n{}\n"), 0o600))
	cur, _, err := runSession(t, "", "current")
	require.NoError(t, err)
	require.Equal(t, uint64(2), cur.TreeHead.Size)
}

// TestAFailedResumeLeavesTheSessionEnded: a resume whose transcript is
// refused, or whose head cannot be recorded, reopens nothing, and a start that
// fails on its transcript mints nothing.
func TestAFailedResumeLeavesTheSessionEnded(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	_, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	_, _, err = runSession(t, "", "start", "--transcript", "/etc/passwd")
	require.Error(t, err)
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "a refused resume left the session open")

	require.NoError(t, os.Chmod(path, 0))
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := os.ReadFile(path); err == nil { // #nosec G304 -- test temp file
		t.Skip("this process reads a 0000 file")
	}
	_, _, err = runSession(t, "", "start")
	require.Error(t, err, "a resume whose head could not be recorded succeeded")
	require.NoError(t, os.Chmod(path, 0o600))
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "a resume whose head could not be recorded left the session open")

	// A first start whose transcript cannot be read leaves no live session.
	t.Setenv("CLAUDE_CODE_SESSION_ID", "00000000-0000-4000-8000-0000000000c8")
	other := filepath.Join(filepath.Dir(path), "00000000-0000-4000-8000-0000000000c8.jsonl")
	require.NoError(t, os.WriteFile(other, []byte("{}\n"), 0o600))
	require.NoError(t, os.Chmod(other, 0))
	_, _, err = runSession(t, "", "start")
	require.Error(t, err, "a first start whose transcript could not be read succeeded")
	require.NoFileExists(t, filepath.Join(os.Getenv("CILOCK_STATE_DIR"), "agent-sessions", "00000000-0000-4000-8000-0000000000c8.json"),
		"a first start that failed left its session record")
	require.NoError(t, os.Chmod(other, 0o600))
	_, _, err = runSession(t, "", "current")
	require.Error(t, err, "a first start that failed left a live session")

	t.Setenv("CLAUDE_CODE_SESSION_ID", "00000000-0000-4000-8000-0000000000c9")
	_, _, err = runSession(t, "", "start")
	require.Error(t, err, "a start with no transcript to find succeeded")
	entries, _ := os.ReadDir(filepath.Join(os.Getenv("CILOCK_STATE_DIR"), "agent-sessions"))
	for _, e := range entries {
		require.NotContains(t, e.Name(), "0000000000c9", "a session was minted for a start that failed")
	}
}

// A final turn the harness writes just before its SessionEnd is in the head
// the end closes the session at.
func TestSessionEndClosesAtTheFinalTurn(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	started, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	require.Equal(t, uint64(2), started.TreeHead.Size)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- test temp file
	require.NoError(t, err)
	_, err = f.WriteString("{\"final\":3}\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	_, _, err = runSession(t, "", "end")
	require.NoError(t, err)
	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	s, err := st.Lookup(sessionTestHarness)
	require.NoError(t, err)
	require.True(t, s.Ended)
	require.NotNil(t, s.Log)
	require.Equal(t, uint64(3), s.Log.Head.Size, "the end closed the session at a head without the final turn")
}

// An end that cannot sync within its budget leaves the session open, at the
// head it had, rather than closing it at a stale one.
func TestSessionEndPastItsDeadlineLeavesTheSessionOpen(t *testing.T) {
	path := sessionEnv(t, sessionTestPrincipal)
	started, _, err := runSession(t, "", "start")
	require.NoError(t, err)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- test temp file
	require.NoError(t, err)
	_, err = f.WriteString("{\"final\":3}\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	prev := endSyncBudget
	endSyncBudget = -time.Second
	t.Cleanup(func() { endSyncBudget = prev })
	_, _, err = runSession(t, "", "end")
	require.ErrorIs(t, err, agentevent.ErrEndDeadline)

	st, err := agentSessionStore(sessionTestPrincipal)
	require.NoError(t, err)
	s, err := st.Lookup(sessionTestHarness)
	require.NoError(t, err)
	require.False(t, s.Ended, "an end past its deadline closed the session")
	require.Equal(t, started.TreeHead.Size, s.Log.Head.Size, "an end past its deadline wrote a head")
}
