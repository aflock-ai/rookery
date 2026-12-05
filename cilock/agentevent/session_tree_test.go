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
	"testing"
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
