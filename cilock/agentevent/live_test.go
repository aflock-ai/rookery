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

package agentevent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestOnlyTheMintingAgentFindsItsLiveSession(t *testing.T) {
	f := newLogFixture(t, "a\n")
	s, _ := f.st.Lookup(f.harness)
	b := Store{Dir: f.st.Dir, Agent: agentB, Adapter: "claude-code"}
	if _, _, err := b.Live("", f.harness); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("another agent's harness session: %v", err)
	}
	if _, _, err := b.Live(s.ID, ""); !errors.Is(err, ErrNoLiveSession) {
		t.Errorf("CILOCK_SESSION_ID naming another agent's session: %v", err)
	}
	if _, _, err := (Store{Dir: f.st.Dir}).Live(s.ID, f.harness); !errors.Is(err, ErrNoAgent) {
		t.Errorf("a store with no agent: %v", err)
	}
	if h, got, err := f.st.Live(s.ID, ""); err != nil || h != f.harness || got.ID != s.ID {
		t.Errorf("CILOCK_SESSION_ID alone: %q %v", h, err)
	}
	if _, _, err := f.st.Live("", harnessN(9)); !errors.Is(err, ErrNoLiveSession) {
		t.Errorf("a harness session with no record: %v", err)
	}
	// A session minted whose transcript was never attached has no log.
	if _, err := f.st.Start(harnessN(8), ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.Live("", harnessN(8)); !errors.Is(err, ErrNoLiveSession) {
		t.Errorf("a session with no log is live: %v", err)
	}
	// A harness started under the session (it inherited CILOCK_SESSION_ID)
	// but with no record of its own is not that session.
	if _, _, err := f.st.Live(s.ID, harnessN(9)); !errors.Is(err, ErrNoLiveSession) {
		t.Errorf("a child harness with no record resolved to its parent: %v", err)
	}
	if _, err := f.st.Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.Live("", f.harness); !errors.Is(err, ErrSessionEnded) {
		t.Errorf("an ended session is live: %v", err)
	}
	if _, _, err := f.st.Live(s.ID, ""); !errors.Is(err, ErrSessionEnded) {
		t.Errorf("an ended session is live through CILOCK_SESSION_ID: %v", err)
	}
}

// TestNoHeadIsRecordedForASessionAfterItsEnd: once Close returns, Sync and
// Checkpoint refuse and the log stays frozen at its last head.
func TestNoHeadIsRecordedForASessionAfterItsEnd(t *testing.T) {
	f := newLogFixture(t, "a\n")
	if _, err := f.st.Sync(f.harness); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	f.append(t, "after the end\n")
	if _, err := f.st.Sync(f.harness); !errors.Is(err, ErrSessionEnded) {
		t.Errorf("Sync after the end: %v", err)
	}
	if _, err := f.st.Checkpoint(f.harness); !errors.Is(err, ErrSessionEnded) {
		t.Errorf("Checkpoint after the end: %v", err)
	}
	if l := logOf(t, f.st, f.harness); l.Head.Size != 1 {
		t.Errorf("the log moved after the end: %+v", l)
	}
}

// TestAResumeRecordsAndReopensInOneStep: a later Begin records the head and
// opens the session together.
func TestAResumeRecordsAndReopensInOneStep(t *testing.T) {
	f := newLogFixture(t, "a\n")
	s, _ := f.st.Lookup(f.harness)
	childTranscript := filepath.Join(filepath.Dir(f.transcript), harnessN(2)+".jsonl")
	if err := os.WriteFile(childTranscript, []byte("c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Begin(harnessN(2), s.ID, childTranscript); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	f.append(t, "b\n")
	got, err := f.st.Begin(f.harness, "", f.transcript)
	if err != nil || got.Session.Ended || got.Synced.State.Head.Size != 2 {
		t.Fatalf("resume: %+v %+v %v", got.Session, got.Synced.State, err)
	}
	if again, _ := f.st.Lookup(f.harness); again.Ended {
		t.Error("the resumed session is still ended on disk")
	}
}

// TestAnEndFreezesTheLogOfEverySessionItCloses: lines written before or after
// an end never move the log of a session the end closed, parent or child.
func TestAnEndFreezesTheLogOfEverySessionItCloses(t *testing.T) {
	f := newLogFixture(t, "a\n")
	s, _ := f.st.Lookup(f.harness)
	childTranscript := filepath.Join(filepath.Dir(f.transcript), harnessN(3)+".jsonl")
	if err := os.WriteFile(childTranscript, []byte("c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Begin(harnessN(3), s.ID, childTranscript); err != nil {
		t.Fatal(err)
	}
	f.append(t, "b\n")
	if _, err := f.st.Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childTranscript, []byte("c\nd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{f.harness, harnessN(3)} {
		if _, err := f.st.Sync(h); !errors.Is(err, ErrSessionEnded) {
			t.Errorf("%s: Sync after the end: %v", h, err)
		}
		if l := logOf(t, f.st, h); l.Head.Size != 1 {
			t.Errorf("%s: the log moved at or after the end: %+v", h, l.Head)
		}
	}
}

// TestAResumeThatCannotReopenKeepsTheLogItHad: when the record write that
// reopens a session fails after its transcript was rewritten, the log is put
// back, so a retry reports the rewrite again and the session stays ended.
func TestAResumeThatCannotReopenKeepsTheLogItHad(t *testing.T) {
	f := newLogFixture(t, "a\nb\n")
	if _, err := f.st.Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	f.write(t, "x\n")
	before := logOf(t, f.st, f.harness)
	prev := writeRecord
	writeRecord = func(Store, string, Session) error { return errors.New("disk full") }
	_, err := f.st.Begin(f.harness, "", f.transcript)
	writeRecord = prev
	if err == nil {
		t.Fatal("a resume whose record write failed succeeded")
	}
	if after := logOf(t, f.st, f.harness); !reflect.DeepEqual(after, before) {
		t.Errorf("the log moved for a resume that failed: %+v, was %+v", after, before)
	}
	if s, _ := f.st.Lookup(f.harness); !s.Ended {
		t.Error("the failed resume reopened the session")
	}
	got, err := f.st.Begin(f.harness, "", f.transcript)
	if err != nil || !got.Synced.Rewrote || got.Synced.State.Epoch != 1 {
		t.Errorf("the retry: %+v rewrote=%v %v", got.Synced.State, got.Synced.Rewrote, err)
	}
}

// TestOpeningsAndEndsOnlyMoveForward: whichever order a late start and a late
// end arrive in, the one that began later decides.
func TestOpeningsAndEndsOnlyMoveForward(t *testing.T) {
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	tick := func(n int) time.Time { return at.Add(time.Duration(n) * time.Second) }
	f := newLogFixture(t, "a\n")
	clock := func(n int) Store { st := f.st; st.Now = func() time.Time { return tick(n) }; return st }

	// Ended at 2; a start that began at 3 is held up; an end that began at 4
	// lands first, then the start: the start is older than the end.
	if _, err := clock(2).Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := clock(4).Close(f.harness, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := clock(3).Begin(f.harness, "", f.transcript); !errors.Is(err, ErrStaleStart) {
		t.Errorf("a start older than the last end reopened the session: %v", err)
	}

	// A start at 6 reopens; an older start (5) lands late and must not move
	// the opening back, so an end that began at 5.5 is stale.
	if _, err := clock(6).Begin(f.harness, "", f.transcript); err != nil {
		t.Fatal(err)
	}
	if _, err := clock(5).Begin(f.harness, "", f.transcript); err != nil {
		t.Fatal(err)
	}
	if err := f.st.End(f.harness, tick(5).Add(500*time.Millisecond)); !errors.Is(err, ErrStaleEnd) {
		t.Errorf("an end older than the opening closed it: %v", err)
	}
	if s, _ := f.st.Lookup(f.harness); s.Ended {
		t.Error("the session ended")
	}
}

// TestAnOlderSidecarLogIsCarriedIntoTheRecord: a session whose log is still in
// the <harness>.log sidecar is live, and its first sync keeps the sidecar's
// epoch and checkpoint.
func TestAnOlderSidecarLogIsCarriedIntoTheRecord(t *testing.T) {
	f := newLogFixture(t, "a\n")
	s, _ := f.st.Lookup(f.harness)
	old := *s.Log
	old.Epoch = 3
	old.Checkpoint = &old.Head
	s.Log = nil
	rec, _ := f.st.path(f.harness)
	if err := f.st.write(rec, s); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(old)
	if err := os.WriteFile(marker(rec, "log"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.Live("", f.harness); err != nil {
		t.Fatalf("a session with a sidecar log is not live: %v", err)
	}
	f.append(t, "b\n")
	got, err := f.st.Checkpoint(f.harness)
	if err != nil || got.State.Epoch != 3 || got.Previous == nil || *got.Previous != old.Head || got.State.Head.Size != 2 {
		t.Fatalf("the first sync dropped the sidecar's history: %+v previous %+v %v", got.State, got.Previous, err)
	}
}

// TestAnEndEndsOnlyItsOwnSession: sessions are independent; a parent's end
// leaves a child open, and the child ends with its own end.
func TestAnEndEndsOnlyItsOwnSession(t *testing.T) {
	f := newLogFixture(t, "a\n")
	parent, _ := f.st.Lookup(f.harness)
	childTranscript := filepath.Join(filepath.Dir(f.transcript), harnessN(4)+".jsonl")
	if err := os.WriteFile(childTranscript, []byte("c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Begin(harnessN(4), parent.ID, childTranscript); err != nil {
		t.Fatal(err)
	}
	if err := f.st.End(f.harness, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.Live("", harnessN(4)); err != nil {
		t.Errorf("a parent's end closed its child: %v", err)
	}
	if err := f.st.End(harnessN(4), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.Live("", harnessN(4)); !errors.Is(err, ErrSessionEnded) {
		t.Errorf("the child's own end did not close it: %v", err)
	}
}

// TestAnEndBeforeAnyStartStopsOnlyOlderStarts: an end for a harness session
// that minted nothing stops a start that began before it, and not one that
// began after it (the harness resumed), whichever reached the store first.
func TestAnEndBeforeAnyStartStopsOnlyOlderStarts(t *testing.T) {
	f := newLogFixture(t, "a\n")
	h := harnessN(9)
	tr := filepath.Join(filepath.Dir(f.transcript), h+".jsonl")
	if err := os.WriteFile(tr, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	clock := func(n int) Store {
		st := f.st
		st.Now = func() time.Time { return at.Add(time.Duration(n) * time.Second) }
		return st
	}
	if err := f.st.End(h, at.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := clock(1).Begin(h, "", tr); !errors.Is(err, ErrHarnessEnded) {
		t.Errorf("a start older than the end minted a session: %v", err)
	}
	if _, err := clock(3).Begin(h, "", tr); err != nil {
		t.Errorf("a start after the end (a resume) was refused: %v", err)
	}
	if _, _, err := f.st.Live("", h); err != nil {
		t.Errorf("the resumed harness session is not live: %v", err)
	}
}

// TestAnOlderEmptyEndMarkerIsDatedByItsFile: an end marker an older store
// wrote empty stops starts that began before the file was written, and no
// later one.
func TestAnOlderEmptyEndMarkerIsDatedByItsFile(t *testing.T) {
	f := newLogFixture(t, "a\n")
	h := harnessN(10)
	tr := filepath.Join(filepath.Dir(f.transcript), h+".jsonl")
	if err := os.WriteFile(tr, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, _ := f.st.path(h)
	if err := os.WriteFile(marker(rec, "ended"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(marker(rec, "ended"), at, at); err != nil {
		t.Fatal(err)
	}
	clock := func(d time.Duration) Store { st := f.st; st.Now = func() time.Time { return at.Add(d) }; return st }
	if _, err := clock(-time.Second).Begin(h, "", tr); !errors.Is(err, ErrHarnessEnded) {
		t.Errorf("a start older than the marker: %v", err)
	}
	if _, err := clock(time.Second).Begin(h, "", tr); err != nil {
		t.Errorf("a start after the marker was refused: %v", err)
	}
	if _, err := clock(-time.Second).Begin(harnessN(10), "", tr); err != nil {
		t.Errorf("once started, the session is found whatever the marker says: %v", err)
	}
}

// TestABeginThatCannotReadLeavesNoSession: a first start whose transcript
// cannot be read publishes no record and no log.
func TestABeginThatCannotReadLeavesNoSession(t *testing.T) {
	f := newLogFixture(t, "a\n")
	other := filepath.Join(filepath.Dir(f.transcript), harnessN(5)+".jsonl")
	if err := os.WriteFile(other, []byte("x\n"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(other); err == nil { // #nosec G304 -- test temp file
		t.Skip("this process reads a 0000 file")
	}
	if _, err := f.st.Begin(harnessN(5), "", other); err == nil {
		t.Fatal("a begin with an unreadable transcript succeeded")
	}
	if _, err := f.st.Lookup(harnessN(5)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed begin published its record: %v", err)
	}
}

func TestHarnessFromEnvNeverGuessesBetweenTwoHarnesses(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	both := map[string]string{"CLAUDE_CODE_SESSION_ID": "c", "CODEX_THREAD_ID": "x"}
	for _, c := range []struct {
		name             string
		env              map[string]string
		nearest          string
		nearestErr       error
		adapter, harness string
		fails            bool
	}{
		{"claude alone", map[string]string{"CLAUDE_CODE_SESSION_ID": "c"}, "", nil, AdapterClaudeCode, "c", false},
		{"codex alone", map[string]string{"CODEX_THREAD_ID": "x"}, "", nil, AdapterCodex, "x", false},
		// A single variable is never second-guessed by the ancestry.
		{"claude alone, codex ancestor", map[string]string{"CLAUDE_CODE_SESSION_ID": "c"}, AdapterCodex, nil, AdapterClaudeCode, "c", false},
		{"codex inside claude", both, AdapterCodex, nil, AdapterCodex, "x", false},
		{"claude inside codex", both, AdapterClaudeCode, nil, AdapterClaudeCode, "c", false},
		{"both, no harness ancestor", both, "", nil, "", "", true},
		{"both, nearest harness has no variable", both, "opencode", nil, "", "", true},
		{"both, ancestry unreadable", both, "", errors.New("no such process"), "", "", true},
		{"neither", nil, "", nil, "", "", false},
	} {
		asked := false
		nearest := func() (string, error) { asked = true; return c.nearest, c.nearestErr }
		a, h, err := HarnessFromEnv(env(c.env), nearest)
		if a != c.adapter || h != c.harness || (err != nil) != c.fails {
			t.Errorf("%s: %q %q %v", c.name, a, h, err)
		}
		if asked != (len(c.env) == 2) {
			t.Errorf("%s: ancestry read %v, want it read only when both are set", c.name, asked)
		}
	}
}

// logOf is the log state harness's session record holds.
func logOf(t *testing.T, st Store, harness string) LogState {
	t.Helper()
	s, err := st.Lookup(harness)
	if err != nil || s.Log == nil {
		t.Fatalf("%s has no log: %v", harness, err)
	}
	return *s.Log
}
