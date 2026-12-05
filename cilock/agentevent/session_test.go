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
	"testing"
	"time"
)

const (
	agentA = "spiffe://acme.example/tenant/9a1b2c3d-0000-4000-8000-000000000001/agent/9a1b2c3d-0000-4000-8000-00000000000a"
	agentB = "spiffe://acme.example/tenant/9a1b2c3d-0000-4000-8000-000000000001/agent/9a1b2c3d-0000-4000-8000-00000000000b"
)

// harnessN is the nth harness session id of a test.
func harnessN(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func TestSessionIDIsUUIDv5OfItsInputs(t *testing.T) {
	id := SessionID(agentA, NoNode, "2026-12-05T10:00:00.123456789Z", "00112233445566778899aabbccddeeff")
	if !uuidRE.MatchString(id) || id[14] != '5' || (id[19] != '8' && id[19] != '9' && id[19] != 'a' && id[19] != 'b') {
		t.Fatalf("%s is not a UUIDv5", id)
	}
	if id != SessionID(agentA, NoNode, "2026-12-05T10:00:00.123456789Z", "00112233445566778899aabbccddeeff") {
		t.Error("not deterministic")
	}
	for _, other := range []string{
		SessionID(agentB, NoNode, "2026-12-05T10:00:00.123456789Z", "00112233445566778899aabbccddeeff"),
		SessionID(agentA, "spiffe://acme.example/tenant/x/node/y", "2026-12-05T10:00:00.123456789Z", "00112233445566778899aabbccddeeff"),
		SessionID(agentA, NoNode, "2026-12-05T10:00:00.123456789Z", "ff112233445566778899aabbccddeeff"),
	} {
		if other == id {
			t.Error("a different input gave the same id")
		}
	}
}

// TestSessionIDMatchesAnIndependentUUIDv5 pins the namespace, field order and
// separator: the expected id is Python's uuid.uuid5 of the same inputs.
func TestSessionIDMatchesAnIndependentUUIDv5(t *testing.T) {
	got := SessionID(agentA, NoNode, "2026-12-05T10:00:00.123456789Z", "00112233445566778899aabbccddeeff")
	if got != "c7d74a43-a7b3-51b8-9711-cea6dc0255e2" {
		t.Errorf("SessionID = %s", got)
	}
}

func TestMintStoresEveryInputAndRecomputes(t *testing.T) {
	at := time.Date(2026, 12, 5, 10, 0, 0, 123456789, time.FixedZone("x", 3600))
	st := Store{Dir: t.TempDir(), Agent: agentA, Now: func() time.Time { return at }}
	s, err := st.Session(harnessN(1))
	if err != nil {
		t.Fatal(err)
	}
	if s.Agent != agentA || s.Node != NoNode || s.StartedAt != "2026-12-05T09:00:00.123456789Z" || len(s.Nonce) != 32 {
		t.Errorf("stored inputs: %+v", s)
	}
	if s.ID != SessionID(s.Agent, s.Node, s.StartedAt, s.Nonce) || s.Parent != "" || s.Depth != 0 {
		t.Errorf("id or root fields wrong: %+v", s)
	}
	if _, err := (Store{Dir: t.TempDir()}).Session(harnessN(1)); !errors.Is(err, ErrNoAgent) {
		t.Errorf("a store with no agent minted: %v", err)
	}
}

func TestStoreRefusesARecordWhoseIDDoesNotRecompute(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	s, err := st.Session(harnessN(1))
	if err != nil {
		t.Fatal(err)
	}
	s.Agent = agentB
	b, _ := json.Marshal(s)
	if err := os.WriteFile(filepath.Join(st.Dir, harnessN(1)+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Session(harnessN(1)); err == nil {
		t.Error("a record whose agent was edited was read")
	}
}

func TestSessionRefusesAnotherAgentsRecord(t *testing.T) {
	dir := t.TempDir()
	if _, err := (Store{Dir: dir, Agent: agentA}).Session(harnessN(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := (Store{Dir: dir, Agent: agentB}).Session(harnessN(1)); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("agent B opened agent A's session: %v", err)
	}
}

func TestOnlyAUUIDv7RecordMayOmitItsInputs(t *testing.T) {
	st := Store{Dir: t.TempDir(), Agent: agentA}
	s, err := st.Session(harnessN(1))
	if err != nil {
		t.Fatal(err)
	}
	stripped := s
	stripped.Nonce = ""
	legacy := Session{ID: "01890a5d-ac96-774b-bcce-b302099a8057", Salt: s.Salt}
	for name, c := range map[string]struct {
		rec Session
		ok  bool
	}{
		"uuidv5 without its nonce":    {stripped, false},
		"uuidv5 id with no inputs":    {Session{ID: s.ID, Salt: s.Salt}, false},
		"uuidv7 carrying an agent":    {Session{ID: legacy.ID, Salt: s.Salt, Agent: agentB}, false},
		"uuidv7 minted before inputs": {legacy, true},
	} {
		b, _ := json.Marshal(c.rec)
		if err := os.WriteFile(filepath.Join(st.Dir, harnessN(1)+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Session(harnessN(1)); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, c.ok)
		}
	}
}
