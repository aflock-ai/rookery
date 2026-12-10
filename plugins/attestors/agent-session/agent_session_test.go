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

package agentsession

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
)

const (
	agent     = "spiffe://acme.example/tenant/9a1b2c3d-0000-4000-8000-000000000001/agent/9a1b2c3d-0000-4000-8000-00000000000a"
	startedAt = "2026-12-05T10:00:00.123456789Z"
	nonce     = "00112233445566778899aabbccddeeff"
)

// tree is a reference RFC 6962 tree of n leaves, the i-th holding seed+i.
func tree(n int, seed byte) *testonly.Tree {
	t := testonly.New(rfc6962.DefaultHasher)
	for i := range n {
		t.AppendData([]byte{seed + byte(i)})
	}
	return t
}

func head(t *testonly.Tree, size uint64) Head {
	return Head{Size: size, Root: hex.EncodeToString(t.HashAt(size))}
}

// valid is an honest run checkpoint from size 3 to size 7.
func valid() Attestor {
	tr := tree(7, 0)
	p, _ := tr.ConsistencyProof(3, 7)
	proofHex := make([]string, len(p))
	for i := range p {
		proofHex[i] = hex.EncodeToString(p[i])
	}
	prev := head(tr, 3)
	return Attestor{
		Session: Session{ID: SessionID(agent, noNode, startedAt, nonce), Agent: agent, Node: noNode, StartedAt: startedAt,
			Nonce: nonce, Harness: "claude-code", HarnessSession: "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c"},
		Action:      "run",
		TreeHead:    head(tr, 7),
		Previous:    &prev,
		Consistency: proofHex,
		Capture:     Capture{Tier: "hooks", Adapter: "claude-code"},
	}
}

// TestSessionIDMatchesCilocks pins the id function to the value cilock's
// agentevent.SessionID and Python's uuid.uuid5 give for the same inputs.
func TestSessionIDMatchesCilocks(t *testing.T) {
	if got := SessionID(agent, noNode, startedAt, nonce); got != "c7d74a43-a7b3-51b8-9711-cea6dc0255e2" {
		t.Fatalf("SessionID = %s", got)
	}
}

func TestAnHonestCheckpointBuildsInEveryShape(t *testing.T) {
	first := valid()
	first.Previous, first.Consistency = nil, nil
	push := valid()
	push.Action = "push"
	rev := uint64(0)
	push.AdmittedRevision = &rev
	seg := valid()
	seg.Segment = &Segment{SHA256: strings.Repeat("ab", 32), From: 3, To: 7, Bytes: 100}
	resent := valid()
	resent.Segment = &Segment{SHA256: strings.Repeat("ab", 32), From: 1, To: 7, Bytes: 100}
	same := valid()
	same.Previous, same.Consistency = &same.TreeHead, nil
	for name, a := range map[string]Attestor{"run": valid(), "first": first, "push": push, "segment": seg, "segment from before previous": resent, "unchanged": same} {
		got, err := NewCheckpoint(a)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := got.Attest(nil); err != nil {
			t.Errorf("%s: Attest: %v", name, err)
		}
	}
}

// TestEveryForgedDimensionIsRefused changes one field of an honest record at a
// time; a record that would lie is better unsigned.
func TestEveryForgedDimensionIsRefused(t *testing.T) {
	rev := uint64(1)
	other := tree(9, 100) // shares no leaf with valid()
	cases := map[string]func(a *Attestor){
		"id not recomputing":           func(a *Attestor) { a.Session.ID = "c7d74a43-a7b3-51b8-9711-cea6dc0255e3" },
		"another agent's id":           func(a *Attestor) { a.Session.Agent += "x" },
		"agent not SPIFFE":             func(a *Attestor) { a.Session.Agent = "acme" },
		"node not SPIFFE":              func(a *Attestor) { a.Session.Node = "laptop" },
		"startedAt not UTC":            func(a *Attestor) { a.Session.StartedAt = "2026-12-05T10:00:00+01:00" },
		"nonce uppercase":              func(a *Attestor) { a.Session.Nonce = strings.ToUpper(nonce) },
		"parent is itself":             func(a *Attestor) { a.Session.Parent = a.Session.ID },
		"parent not a uuid":            func(a *Attestor) { a.Session.Parent = "p" },
		"harness unknown":              func(a *Attestor) { a.Session.Harness = "cursor" },
		"harnessSession not a uuid":    func(a *Attestor) { a.Session.HarnessSession = "abc" },
		"action unknown":               func(a *Attestor) { a.Action = "deploy" },
		"negative epoch":               func(a *Attestor) { a.Epoch = -1 },
		"tier unknown":                 func(a *Attestor) { a.Capture.Tier = "proxy" },
		"adapter malformed":            func(a *Attestor) { a.Capture.Adapter = "Claude Code" },
		"adapterVersion not semver":    func(a *Attestor) { a.Capture.AdapterVersion = "latest" },
		"admittedRevision on a run":    func(a *Attestor) { a.AdmittedRevision = &rev },
		"push without a revision":      func(a *Attestor) { a.Action = "push" },
		"root uppercase":               func(a *Attestor) { a.TreeHead.Root = strings.ToUpper(a.TreeHead.Root) },
		"root of another tree":         func(a *Attestor) { a.TreeHead = head(other, 7) },
		"previous of another tree":     func(a *Attestor) { p := head(other, 3); a.Previous = &p },
		"previous larger":              func(a *Attestor) { p := Head{8, a.TreeHead.Root}; a.Previous = &p },
		"a proof hash flipped":         func(a *Attestor) { a.Consistency[0] = strings.Repeat("0", 64) },
		"a proof hash dropped":         func(a *Attestor) { a.Consistency = a.Consistency[1:] },
		"a proof without previous":     func(a *Attestor) { a.Previous = nil },
		"no proof for a grown head":    func(a *Attestor) { a.Consistency = nil },
		"size 0 with a root":           func(a *Attestor) { p := Head{0, a.TreeHead.Root}; a.Previous, a.Consistency = &p, nil },
		"segment starting at the head": func(a *Attestor) { a.Segment = &Segment{strings.Repeat("ab", 32), 7, 7, 1} },
		"segment on an unchanged head": func(a *Attestor) {
			a.Previous, a.Consistency = &a.TreeHead, nil
			a.Segment = &Segment{strings.Repeat("ab", 32), 3, 7, 1}
		},
		"segment past the head":        func(a *Attestor) { a.Segment = &Segment{strings.Repeat("ab", 32), 3, 8, 1} },
		"segment digest malformed":     func(a *Attestor) { a.Segment = &Segment{"ab", 3, 7, 1} },
		"segment empty":                func(a *Attestor) { a.Segment = &Segment{strings.Repeat("ab", 32), 3, 7, 0} },
		"a proof longer than any tree": func(a *Attestor) { a.Consistency = append(a.Consistency, make([]string, maxProof)...) },
	}
	for name, forge := range cases {
		a := valid()
		forge(&a)
		if _, err := NewCheckpoint(a); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestASessionNamesRealSPIFFEIDs: an agent or node that is not a SPIFFE ID
// is refused even when the session id recomputes from it, so the id check
// cannot mask the format check.
func TestASessionNamesRealSPIFFEIDs(t *testing.T) {
	for _, bad := range []string{"spiffe://", "spiffe:///agent", "spiffe://Example.org/a", "spiffe://td:443/a",
		"spiffe://u@td/a", "spiffe://td/a?x=1", "spiffe://td/a#f", "spiffe://td/", "spiffe://td//a", "spiffe://td/./a", "spiffe://td/a b"} {
		for _, field := range []string{"agent", "node"} {
			a := valid()
			if field == "agent" {
				a.Session.Agent = bad
			} else {
				a.Session.Node = bad
			}
			a.Session.ID = SessionID(a.Session.Agent, a.Session.Node, a.Session.StartedAt, a.Session.Nonce)
			if _, err := NewCheckpoint(a); err == nil {
				t.Errorf("session %s %q was accepted", field, bad)
			}
		}
	}
	a := valid()
	a.Session.Node = "spiffe://platform.example/node/n-1"
	a.Session.ID = SessionID(a.Session.Agent, a.Session.Node, a.Session.StartedAt, a.Session.Nonce)
	if _, err := NewCheckpoint(a); err != nil {
		t.Errorf("a real node SPIFFE ID was refused: %v", err)
	}
}

func TestTheRegistryAttestorRefusesToAttest(t *testing.T) {
	got, err := attestation.GetAttestors([]string{Name})
	if err != nil || len(got) != 1 || got[0].Type() != Type {
		t.Fatalf("agent-session is not registered as %s: %v", Type, err)
	}
	t.Setenv(ReplayEnv, "")
	if err := got[0].Attest(nil); !errors.Is(err, ErrNotFilled) {
		t.Fatalf("an unfilled agent-session attested: %v", err)
	}
}

// TestAReplayedRecordIsHeldToEveryCheck: the test-binary replay fills the
// attestor only through NewCheckpoint, so a tampered record is refused like a
// filled one, and a record with an unknown field is refused outright.
func TestAReplayedRecordIsHeldToEveryCheck(t *testing.T) {
	honest, err := json.Marshal(valid())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(ReplayEnv, string(honest))
	a := New()
	if err := a.Attest(nil); err != nil || !a.filled {
		t.Fatalf("an honest replay: %v", err)
	}
	forged := valid()
	forged.TreeHead.Root = strings.Repeat("ab", 32)
	bad, _ := json.Marshal(forged)
	t.Setenv(ReplayEnv, string(bad))
	if err := New().Attest(nil); err == nil {
		t.Error("a replayed record whose proof does not verify was accepted")
	}
	t.Setenv(ReplayEnv, `{"text":"x"}`)
	if err := New().Attest(nil); err == nil {
		t.Error("a replayed record with an unknown field was accepted")
	}
}

// TestNoTextReachesThePredicate: the predicate's keys are exactly the
// contract's, so no field can carry transcript text.
func TestNoTextReachesThePredicate(t *testing.T) {
	a := valid()
	a.Segment = &Segment{SHA256: strings.Repeat("ab", 32), From: 3, To: 7, Bytes: 1}
	got, err := NewCheckpoint(a)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	want := []string{"action", "capture", "consistency", "epoch", "previous", "segment", "session", "treeHead"}
	if len(m) != len(want) {
		t.Fatalf("predicate keys %v", m)
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("predicate lacks %q", k)
		}
	}
}

// Attestor only: any of these interfaces would let agent-chosen data shape
// what a policy resolves or verifies (package doc).
func TestImplementsAttestorOnly(t *testing.T) {
	var a any = New()
	for name, ok := range map[string]bool{
		"Subjecter": is[attestation.Subjecter](a), "Materialer": is[attestation.Materialer](a),
		"Producer": is[attestation.Producer](a), "BackReffer": is[attestation.BackReffer](a),
		"Exporter": is[attestation.Exporter](a),
	} {
		if ok {
			t.Errorf("agent-session implements %s", name)
		}
	}
}

func is[T any](a any) bool { _, ok := a.(T); return ok }

func TestDetectorYAMLParses(t *testing.T) {
	d, err := detection.ParseDetectorYAML(detectorYAML)
	if err != nil {
		t.Fatalf("detector.yaml: %v", err)
	}
	if d.Name != Name {
		t.Errorf("name mismatch: yaml=%q plugin=%q", d.Name, Name)
	}
}

// The published schema carries the closed sets check() enforces.
func TestSchemaEnumsMatchCheck(t *testing.T) {
	b, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range [][]string{Actions, Harnesses, Tiers} {
		for _, v := range set {
			if !strings.Contains(string(b), `"`+v+`"`) {
				t.Errorf("schema does not list %q", v)
			}
		}
	}
}
