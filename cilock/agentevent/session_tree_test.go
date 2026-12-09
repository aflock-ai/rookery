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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartChildNamesItsParentAndIsIdempotent(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	root, err := st.Start(harnessN(1), "")
	if err != nil || !root.Minted || root.Refused != "" {
		t.Fatalf("root: %+v %v", root, err)
	}
	child, err := st.Start(harnessN(2), root.Session.ID)
	if err != nil || !child.Minted || child.Session.Parent != root.Session.ID || child.Session.Depth != 1 {
		t.Fatalf("child: %+v %v", child, err)
	}
	again, err := st.Start(harnessN(2), "")
	if err != nil || again.Minted || again.Session != child.Session {
		t.Errorf("a second start of the same harness session: %+v %v", again, err)
	}
}

func TestASessionRecordsTheAdapterThatMintedIt(t *testing.T) {
	dir := t.TempDir()
	root, err := Store{Dir: dir, Agent: agentA, Adapter: "claude-code"}.Start(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	child, err := Store{Dir: dir, Agent: agentA, Adapter: "codex"}.Start(harnessN(2), root.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The parent's hook ends the subtree; each end names its own harness.
	pending, err := Store{Dir: dir, Agent: agentA, Adapter: "claude-code"}.Close(harnessN(1), "")
	if err != nil || len(pending) != 2 {
		t.Fatalf("close: %v %v", pending, err)
	}
	if pending[0].Session.ID != child.Session.ID || pending[0].Session.Adapter != "codex" || pending[1].Session.Adapter != "claude-code" {
		t.Errorf("pending ends: %+v", pending)
	}
	if err := checkMinted(child.Session); err != nil {
		t.Errorf("the adapter changed the id: %v", err)
	}
}

func TestStartRefusesAnotherAgentsSessionAsParent(t *testing.T) {
	dir := t.TempDir()
	theirs, err := (Store{Dir: dir, Agent: agentB}).Start(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	mine, err := (Store{Dir: dir, Agent: agentA}).Start(harnessN(2), theirs.Session.ID)
	if err != nil || !mine.Minted || mine.Refused == "" || mine.Session.Parent != "" || mine.Session.Depth != 0 {
		t.Fatalf("start under another agent's session: %+v %v", mine, err)
	}
	b := theirs.Session
	if SessionID(agentA, b.Node, b.StartedAt, b.Nonce) == b.ID {
		t.Error("another agent's session id recomputes under this agent's SPIFFE ID")
	}
}

func TestStartRefusesAnUnknownOrEndedParent(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	root, err := st.Start(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	ended := root.Session
	ended.Ended = true
	b, _ := json.Marshal(ended)
	if err := os.WriteFile(filepath.Join(st.Dir, harnessN(1)+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	for i, inherited := range []string{root.Session.ID, "01890a5d-ac96-774b-bcce-b302099a8057", "not-a-uuid"} {
		got, err := st.Start(harnessN(10+i), inherited)
		if err != nil || got.Refused == "" || got.Session.Parent != "" {
			t.Errorf("%s: %+v %v", inherited, got, err)
		}
	}
}

// chain starts a root and four children, each under the last, and returns
// the five sessions.
func chain(t *testing.T, st Store) []Session {
	t.Helper()
	var out []Session
	parent := ""
	for i := 1; i <= MaxDepth+1; i++ {
		s, err := st.Start(harnessN(i), parent)
		if err != nil || !s.Minted || s.Session.Depth != i-1 {
			t.Fatalf("depth %d: %+v %v", i-1, s, err)
		}
		out = append(out, s.Session)
		parent = s.Session.ID
	}
	return out
}

func TestTheDepthCapOwnsNothingAndIsKept(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	deepest := chain(t, st)[MaxDepth]
	capped, err := st.Start(harnessN(99), deepest.ID)
	if err != nil || capped.Minted || !capped.Capped || capped.Session != deepest {
		t.Fatalf("capped start: %+v %v", capped, err)
	}
	if _, err := os.Stat(filepath.Join(st.Dir, harnessN(99)+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a capped start wrote a record: %v", err)
	}
	// Without the inherited id, the same harness is still capped, never a root.
	again, err := st.Start(harnessN(99), "")
	if err != nil || !again.Capped || again.Minted || again.Session.ID != deepest.ID {
		t.Errorf("a capped harness started again: %+v %v", again, err)
	}
}

func TestMintRefusesAChildPastTheDepthCap(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	if _, err := st.mint(&Session{ID: harnessN(1), Depth: MaxDepth}); err == nil {
		t.Error("minted a child past the depth cap")
	}
}

func TestResolveTakesTheEnvOnlyForTheSignersSession(t *testing.T) {
	dir := t.TempDir()
	mine := Store{Dir: dir, Agent: agentA}
	theirs, _ := (Store{Dir: dir, Agent: agentB}).Start(harnessN(1), "")
	own, _ := mine.Start(harnessN(2), "")
	other, _ := mine.Start(harnessN(3), "")
	if s, ok := mine.Resolve(other.Session.ID, harnessN(2)); !ok || s != other.Session {
		t.Errorf("env naming the signer's session: %+v %v", s, ok)
	}
	if s, ok := mine.Resolve(theirs.Session.ID, harnessN(2)); !ok || s != own.Session {
		t.Errorf("env naming another agent's session: %+v %v", s, ok)
	}
	if s, ok := mine.Resolve("", harnessN(1)); ok {
		t.Errorf("resolved another agent's harness record %s", s.ID)
	}
	if s, ok := mine.Resolve("", harnessN(9)); ok {
		t.Errorf("resolved %+v from nothing", s)
	}
	if _, err := (Store{Dir: dir, Agent: agentB}).Start(harnessN(2), ""); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("agent B started on agent A's record: %v", err)
	}
}

func TestStartFailsOnARecordItCannotRead(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	root, err := st.Start(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(st.Dir, harnessN(2)+".json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Start(harnessN(3), root.Session.ID); err == nil {
		t.Errorf("a start passed over an unreadable record: %+v", got)
	}
	if err := os.Remove(filepath.Join(st.Dir, harnessN(2)+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, harnessN(2)+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Start(harnessN(3), root.Session.ID); err != nil || got.Session.Parent != root.Session.ID {
		t.Errorf("a malformed record blocked a start: %+v %v", got, err)
	}
}

func ids(owned []Owned) []string {
	out := make([]string, 0, len(owned))
	for _, o := range owned {
		out = append(out, o.Session.ID)
	}
	return out
}

func TestCloseClosesTheSubtreeAndListsPendingEndsDeepestFirst(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	sessions := chain(t, st)
	if _, err := (Store{Dir: st.Dir, Agent: agentB}).Start(harnessN(30), ""); err != nil {
		t.Fatal(err)
	}
	pending, err := st.Close(harnessN(2), "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{sessions[4].ID, sessions[3].ID, sessions[2].ID, sessions[1].ID}
	if fmt.Sprint(ids(pending)) != fmt.Sprint(want) {
		t.Fatalf("pending = %v, want %v", ids(pending), want)
	}
	// No child is admitted under a closing session, before any end is signed.
	if got, err := st.Start(harnessN(40), sessions[3].ID); err != nil || got.Session.Parent != "" {
		t.Errorf("a child was admitted under a closed session: %+v %v", got, err)
	}
	// A failed end stays pending; a signed one does not come back.
	if err := st.MarkEndSigned(pending[0]); err != nil {
		t.Fatal(err)
	}
	again, err := st.Close(harnessN(2), "")
	if err != nil || fmt.Sprint(ids(again)) != fmt.Sprint(want[1:]) {
		t.Errorf("after one signed end: %v %v", ids(again), err)
	}
	root, err := st.Close(harnessN(1), "")
	if err != nil || fmt.Sprint(ids(root)) != fmt.Sprint(append(want[1:], sessions[0].ID)) {
		t.Errorf("the root's close: %v %v", ids(root), err)
	}
}

func TestAnEndBeforeTheStartMintsNothingLater(t *testing.T) {
	at := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	ended := Store{Dir: t.TempDir(), Agent: agentA, Now: func() time.Time { return at }}
	if pending, err := ended.Close(harnessN(1), ""); err != nil || len(pending) != 0 {
		t.Fatalf("close of a harness with no session: %v %v", pending, err)
	}
	late := Store{Dir: ended.Dir, Agent: agentA, Now: func() time.Time { return at.Add(-time.Second) }}
	if got, err := late.Start(harnessN(1), ""); !errors.Is(err, ErrHarnessEnded) {
		t.Errorf("a start that began before its end: %+v %v", got, err)
	}
}

func TestReopenOnlyOnResume(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	root, _ := st.Start(harnessN(1), "")
	pending, err := st.Close(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MarkEndSigned(pending[0]); err != nil {
		t.Fatal(err)
	}
	if late, err := st.Start(harnessN(1), ""); err != nil || !late.Session.Ended {
		t.Errorf("a late hook reopened a closed session: %+v %v", late, err)
	}
	if err := st.Reopen(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	child, err := st.Start(harnessN(2), root.Session.ID)
	if err != nil || child.Session.Parent != root.Session.ID {
		t.Errorf("a resumed session's child: %+v %v", child, err)
	}
	if pending, err := st.Close(harnessN(1), ""); err != nil || len(pending) != 2 {
		t.Errorf("a resumed session's next end: %v %v", ids(pending), err)
	}
}

func TestClaimEndIsHeldByOneProcessForOneClose(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	if _, err := st.Session(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	pending, err := st.Close(harnessN(1), "")
	if err != nil || len(pending) != 1 {
		t.Fatalf("close: %v %v", ids(pending), err)
	}
	o := pending[0]
	release, err := st.ClaimEnd(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimEnd(o); !errors.Is(err, ErrEndClaimed) {
		t.Errorf("a second claim: %v", err)
	}
	// A resume while the old end is in flight: the old end must not close
	// the resumed session or count as its next end.
	if err := st.Reopen(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkEndSigned(o); !errors.Is(err, ErrEndClaimed) {
		t.Errorf("an end for an earlier close was recorded: %v", err)
	}
	release()
	if s, _ := st.Lookup(harnessN(1)); s.Ended || s.EndSigned {
		t.Errorf("the resumed session was closed by the old end: %+v", s)
	}
	next, err := st.Close(harnessN(1), "")
	if err != nil || len(next) != 1 || next[0].Session.Closes != o.Session.Closes+1 {
		t.Fatalf("the next close: %+v %v", next, err)
	}
	if _, err := st.ClaimEnd(o); !errors.Is(err, ErrEndClaimed) {
		t.Errorf("a claim for an earlier close: %v", err)
	}
	release, err = st.ClaimEnd(next[0])
	if err != nil {
		t.Fatalf("a released claim was not free: %v", err)
	}
	if err := st.MarkEndSigned(next[0]); err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := st.ClaimEnd(next[0]); !errors.Is(err, ErrEndClaimed) {
		t.Errorf("a signed end was claimed: %v", err)
	}
}

func TestAClosedAncestorAdmitsNothingBelowIt(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	sessions := chain(t, st)
	// A close cut short after the top of the subtree was written.
	top := sessions[0]
	top.Ended = true
	b, _ := json.Marshal(top)
	if err := os.WriteFile(filepath.Join(st.Dir, harnessN(1)+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := st.Start(harnessN(50), sessions[2].ID)
	if err != nil || got.Session.Parent != "" || got.Refused == "" {
		t.Errorf("a child was admitted under an ended ancestor: %+v %v", got, err)
	}
}

func TestCloseFailsOnARecordItCannotRead(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	if _, err := st.Session(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(st.Dir, harnessN(2)+".json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Close(harnessN(1), ""); err == nil {
		t.Errorf("close passed over an unreadable record: %v", ids(got))
	}
	if err := os.Remove(filepath.Join(st.Dir, harnessN(2)+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, harnessN(3)+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Close(harnessN(1), ""); err != nil || len(got) != 1 {
		t.Errorf("a malformed record blocked a close: %v %v", ids(got), err)
	}
}

func TestEveryChangeRefusesAnotherAgentsRecord(t *testing.T) {
	dir := t.TempDir()
	if _, err := (Store{Dir: dir, Agent: agentA}).Start(harnessN(1), ""); err != nil {
		t.Fatal(err)
	}
	b := Store{Dir: dir, Agent: agentB}
	if _, err := b.Start(harnessN(1), ""); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("start: %v", err)
	}
	if _, err := b.Close(harnessN(1), ""); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("close: %v", err)
	}
	if err := b.Reopen(harnessN(1)); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("reopen: %v", err)
	}
	if err := b.MarkEndSigned(Owned{Harness: harnessN(1)}); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("end signed: %v", err)
	}
	pending, err := (Store{Dir: dir, Agent: agentA}).Close(harnessN(1), "")
	if err != nil || len(pending) != 1 {
		t.Fatalf("close: %v %v", ids(pending), err)
	}
	if _, err := b.ClaimEnd(pending[0]); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("claim: %v", err)
	}
	if s, ok := b.Resolve("", harnessN(1)); ok {
		t.Errorf("resolve: %s", s.ID)
	}
}

func TestACappedHarnessIsRefusedToAnotherAgentAndAnUnreadableCapFails(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	deepest := chain(t, st)[MaxDepth]
	if _, err := st.Start(harnessN(99), deepest.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := (Store{Dir: st.Dir, Agent: agentB}).Start(harnessN(99), ""); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("agent B got agent A's parent through a cap: %+v %v", got, err)
	}
	if _, err := (Store{Dir: st.Dir, Agent: agentB}).Close(harnessN(99), ""); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("agent B closed agent A's capped harness: %v", err)
	}
	if err := os.Chmod(filepath.Join(st.Dir, harnessN(99)+".capped"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(st.Dir, harnessN(99)+".capped")); err == nil {
		t.Skip("this process reads a 0000 file")
	}
	if got, err := st.Start(harnessN(99), ""); err == nil {
		t.Errorf("an unreadable cap was read as no cap: %+v", got)
	}
}

func TestResolveGivesNoAnswerWhenTheStoreCannotBeRead(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	own, _ := st.Start(harnessN(1), "")
	other, _ := st.Start(harnessN(2), "")
	if err := os.Mkdir(filepath.Join(st.Dir, harnessN(3)+".json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if s, ok := st.Resolve(other.Session.ID, harnessN(1)); ok {
		t.Errorf("resolved %s (own %s) from a store it could not read", s.ID, own.Session.ID)
	}
}

func TestACheckpointClaimAfterACloseIsRefused(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	// A hook started the session, then the end closed it before the hook
	// took the signing lock: the claim, not the earlier read, refuses it.
	if _, err := st.Start(harnessN(1), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Close(harnessN(1), ""); err != nil {
		t.Fatal(err)
	}
	if _, release, err := st.ClaimCheckpoint(harnessN(1)); !errors.Is(err, ErrSessionEnded) || release != nil {
		t.Errorf("a checkpoint was claimed after the close: %v", err)
	}
	// While a checkpoint holds the lock, the end waits for it.
	if err := st.Reopen(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	_, release, err := st.ClaimCheckpoint(harnessN(1))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := st.Close(harnessN(1), "")
	if err != nil || len(pending) != 1 {
		t.Fatalf("close: %v %v", ids(pending), err)
	}
	if _, err := st.ClaimEnd(pending[0]); !errors.Is(err, ErrEndClaimed) {
		t.Errorf("the end was claimed while a checkpoint held the lock: %v", err)
	}
	release()
	endRelease, err := st.ClaimEnd(pending[0])
	if err != nil {
		t.Fatalf("the end after the checkpoint: %v", err)
	}
	endRelease()
}

func TestAnEndForAnEarlierOpeningIsRefused(t *testing.T) {
	at := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	st := Store{Dir: t.TempDir(), Agent: agentA, Now: func() time.Time { return at }}
	got, err := st.Start(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	first := got.Session.OpenedAt
	if first != got.Session.StartedAt {
		t.Fatalf("a new session opens when it starts: %+v", got.Session)
	}
	if _, err := st.Close(harnessN(1), first); err != nil {
		t.Fatal(err)
	}
	// The agent exits and resumes; the old end, sent async, lands late.
	at = at.Add(time.Second)
	if err := st.Reopen(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Close(harnessN(1), first); !errors.Is(err, ErrStaleEnd) {
		t.Errorf("an end for the earlier opening closed the resumed session: %v", err)
	}
	s, err := st.Lookup(harnessN(1))
	if err != nil || s.Ended || s.OpenedAt == first {
		t.Fatalf("after the stale end: %+v %v", s, err)
	}
	if pending, err := st.Close(harnessN(1), s.OpenedAt); err != nil || len(pending) != 1 {
		t.Errorf("the end for the current opening: %v %v", ids(pending), err)
	}
}

func TestAResumeBeforeTheEndArrivesStillOutdatesIt(t *testing.T) {
	at := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	st := Store{Dir: t.TempDir(), Agent: agentA, Now: func() time.Time { return at }}
	got, err := st.Start(harnessN(1), "")
	if err != nil {
		t.Fatal(err)
	}
	first := got.Session.OpenedAt
	// The end for the first opening is still queued when the resume lands.
	at = at.Add(time.Second)
	if err := st.Reopen(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Close(harnessN(1), first); !errors.Is(err, ErrStaleEnd) {
		t.Errorf("an end queued before the resume closed the resumed session: %v", err)
	}
	if s, err := st.Lookup(harnessN(1)); err != nil || s.Ended {
		t.Errorf("after the late end: %+v %v", s, err)
	}
}

func TestStartSignedIsRecorded(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	if _, err := st.Start(harnessN(1), ""); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkStartSigned(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	s, release, err := st.ClaimCheckpoint(harnessN(1))
	if err != nil || !s.StartSigned {
		t.Fatalf("claim: %+v %v", s, err)
	}
	release()
}

func TestAUUIDv7RecordStaysReadableThroughItsLifecycle(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	legacy := Session{ID: "01890a5d-ac96-774b-bcce-b302099a8057", Salt: strings.Repeat("ab", 32)}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(st.Dir, harnessN(1)+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	pending, err := st.Close(harnessN(1), "")
	if err != nil || len(pending) != 1 {
		t.Fatalf("close: %v %v", ids(pending), err)
	}
	if err := st.MarkEndSigned(pending[0]); err != nil {
		t.Fatal(err)
	}
	if err := st.Reopen(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	if s, err := st.Lookup(harnessN(1)); err != nil || s.ID != legacy.ID || s.Ended {
		t.Errorf("the record after a close, an end and a resume: %+v %v", s, err)
	}
}
