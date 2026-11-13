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

package gitchanges

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// history is the design document's section 12 repository: main moves from B0
// to M (changes auth/x) and to T (changes src/main.go); the push C branches
// from M and puts auth/x back.
type history struct {
	r             *repo
	b0, m, c, tip string
}

func newHistory(t *testing.T) history {
	r := newRepo(t)
	h := history{r: r}
	h.b0 = r.commit("B0", map[string]*string{"auth/x": s("v0\n"), "auth/y": s("y\n"), "docs/a.md": s("a\n"), "src/main.go": s("m\n")})
	h.m = r.commit("M", map[string]*string{"auth/x": s("v1\n")})
	r.git("checkout", "-q", "-b", "pr")
	h.c = r.commit("C", map[string]*string{"auth/x": s("v0\n"), "docs/a.md": s("a2\n")})
	r.git("checkout", "-q", "main")
	h.tip = r.commit("T", map[string]*string{"src/main.go": s("main2\n")})
	return h
}

func (h history) facts(t *testing.T, base string) Facts {
	oid := func(rev string) OID {
		id, err := ParseOID(strings.TrimSpace(h.r.git("rev-parse", rev)))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	return Facts{Commit: oid(h.c), CommitTree: h.r.tree(h.c), Base: oid(base), BaseTree: h.r.tree(base)}
}

// mint is what a minter does for base: encode, assemble, and carry every head
// tree (the pack is assumed to contain none of them).
func (h history) mint(t *testing.T, base string) (*Attestation, Facts, [][]byte) {
	f := h.facts(t, base)
	built, err := Encode(h.r, f.BaseTree, f.CommitTree)
	if err != nil {
		t.Fatal(err)
	}
	carry := make([][]byte, 0, len(built.HeadTrees))
	for _, id := range built.HeadTrees {
		raw, _ := h.r.Tree(id)
		carry = append(carry, raw)
	}
	return Assemble(f, &Target{Ref: "refs/heads/main", Tip: h.tip}, built, carry), f, carry
}

// wire sends the attestation through JSON, as the platform receives it.
func wire(t *testing.T, a *Attestation) *Attestation {
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var out Attestation
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func changeLines(cs []Change) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Status+" "+c.Path)
	}
	return out
}

func TestAttestationVerifiesFromItsOwnTrees(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	res := Verify(wire(t, a), f, nil)
	if !res.Complete || !reflect.DeepEqual(changeLines(res.Changes), []string{"M auth/x", "M docs/a.md"}) {
		t.Fatalf("%v", res)
	}
}

func TestAttestationVerifiesFromPackTrees(t *testing.T) {
	// The normal case: the pack holds the head trees and the attestation
	// carries none.
	h := newHistory(t)
	_, f, carry := h.mint(t, h.m)
	built, _ := Encode(h.r, f.BaseTree, f.CommitTree)
	a := Assemble(f, nil, built, nil)
	if len(a.HeadTrees) != 0 {
		t.Fatal("carried a tree it was told not to")
	}
	if res := Verify(wire(t, a), f, carry); !res.Complete {
		t.Fatalf("%v", res)
	}
	if res := Verify(wire(t, a), f, nil); res.Reason != ReasonHeadTreeMiss {
		t.Fatalf("no pack trees: %v", res)
	}
}

func TestListWithoutAuthXIsListMismatch(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	a = wire(t, a)
	for i, c := range a.Changes {
		if c.Path == "auth/x" {
			a.Changes = append(a.Changes[:i], a.Changes[i+1:]...)
			break
		}
	}
	if res := Verify(a, f, nil); res.Complete || res.Reason != ReasonListMismatch {
		t.Fatalf("%v", res)
	}
}

func TestAnyEditedListIsListMismatch(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	edits := map[string]func(*Attestation){
		"extra":     func(a *Attestation) { a.Changes = append(a.Changes, WireChange{Path: "zzz", Status: "A"}) },
		"status":    func(a *Attestation) { a.Changes[0].Status = "D" },
		"path":      func(a *Attestation) { a.Changes[0].Path = "docs/other" },
		"old path":  func(a *Attestation) { a.Changes[0].OldPath = "auth/x" },
		"reordered": func(a *Attestation) { a.Changes[0], a.Changes[1] = a.Changes[1], a.Changes[0] },
		"emptied":   func(a *Attestation) { a.Changes = nil },
	}
	for name, edit := range edits {
		b := wire(t, a)
		edit(b)
		if res := Verify(b, f, nil); res.Complete || res.Reason != ReasonListMismatch {
			t.Errorf("%s: %v", name, res)
		}
	}
}

// TestStaleBaseNeverMatchesMergeBase is the revert hide of the document: an
// attestation built against B0 is internally valid and lists only docs/a.md,
// and it is refused because the base the forge picked is M.
func TestStaleBaseNeverMatchesMergeBase(t *testing.T) {
	h := newHistory(t)
	stale, staleFacts, _ := h.mint(t, h.b0)
	if res := Verify(wire(t, stale), staleFacts, nil); !res.Complete ||
		!reflect.DeepEqual(changeLines(res.Changes), []string{"M docs/a.md"}) {
		t.Fatalf("the stale proof is valid for its own base and hides the revert: %v", res)
	}
	truth := h.facts(t, h.m)
	res := Verify(wire(t, stale), truth, nil)
	if res.Complete || res.Reason != ReasonBaseMismatch {
		t.Fatalf("a stale base was accepted: %v", res)
	}
	// And the tip of the target is not the base either: it over-reports.
	over, overFacts, _ := h.mint(t, h.tip)
	if res := Verify(wire(t, over), truth, nil); res.Complete || res.Reason != ReasonBaseMismatch {
		t.Fatalf("a target-tip base was accepted: %v", res)
	}
	_ = overFacts
}

func TestAttestationOfAnotherCommitIsRefused(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	other := f
	other.Commit = OID{9}
	if res := Verify(wire(t, a), other, nil); res.Reason != ReasonCommitMismatch {
		t.Fatalf("%v", res)
	}
	other = f
	other.CommitTree = OID{9}
	if res := Verify(wire(t, a), other, nil); res.Reason != ReasonCommitMismatch {
		t.Fatalf("%v", res)
	}
	other = f
	other.BaseTree = OID{9}
	if res := Verify(wire(t, a), other, nil); res.Reason != ReasonBaseMismatch {
		t.Fatalf("%v", res)
	}
}

func TestIncompleteVersionAndHashAreRefused(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	cases := map[string]struct {
		edit   func(*Attestation)
		reason string
	}{
		"signed incomplete": {func(a *Attestation) { a.Status = StatusIncomplete; a.Reason = "shallow" }, ReasonAttIncomplete},
		"empty status":      {func(a *Attestation) { a.Status = "" }, ReasonAttIncomplete},
		"future version":    {func(a *Attestation) { a.Version = 2 }, ReasonTypeUnknown},
		"sha256":            {func(a *Attestation) { a.Hash = "sha256" }, ReasonUnsupported},
	}
	for name, c := range cases {
		b := wire(t, a)
		c.edit(b)
		if res := Verify(b, f, nil); res.Complete || res.Reason != c.reason {
			t.Errorf("%s: %v", name, res)
		}
	}
	if res := Verify(nil, f, nil); res.Complete {
		t.Fatal("nil attestation verified")
	}
}

func TestOversizePayloadIsTooLarge(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	b := wire(t, a)
	for i := 0; i < 2000; i++ {
		b.Changes = append(b.Changes, WireChange{Path: fmt.Sprintf("generated/path/number/%06d/file.go", i), Status: "A"})
	}
	if res := Verify(b, f, nil); res.Reason != ReasonTooLarge {
		t.Fatalf("%v", res)
	}
	// The minter side: a build that cannot fit signs an honest incomplete.
	m := memTrees{}
	var files []byte
	for i := 0; i < 2000; i++ {
		files = append(files, rawEntry("100644", fmt.Sprintf("generated-file-name-%06d.go", i), OID{byte(i), byte(i >> 8), 1})...)
	}
	built, err := Encode(m, m.add(t, nil), m.add(t, files))
	if err != nil {
		t.Fatal(err)
	}
	big := Assemble(Facts{CommitTree: m.add(t, files), BaseTree: m.add(t, nil)}, nil, built, nil)
	if big.Status != StatusIncomplete || big.Reason != ReasonTooLarge || len(big.Changes) != 0 || big.Delta != "" {
		t.Fatalf("%+v", big)
	}
}

func TestInflationBombIsTooLarge(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	bomb := append([]byte{flagZlib}, deflate(make([]byte, MaxDelta+1))...)
	b := wire(t, a)
	b.Delta = base64.StdEncoding.EncodeToString(bomb)
	if res := Verify(b, f, nil); res.Reason != ReasonTooLarge {
		t.Fatalf("delta bomb: %v", res)
	}
	b = wire(t, a)
	b.HeadTrees = append(b.HeadTrees, base64.StdEncoding.EncodeToString(deflate(make([]byte, MaxDelta+1))))
	if res := Verify(b, f, nil); res.Reason != ReasonTooLarge {
		t.Fatalf("tree bomb: %v", res)
	}
	for name, bad := range map[string]string{"not base64": "%%%", "unknown flag": base64.StdEncoding.EncodeToString([]byte{7, 1}), "bad zlib": base64.StdEncoding.EncodeToString([]byte{flagZlib, 1, 2, 3})} {
		b = wire(t, a)
		b.Delta = bad
		if res := Verify(b, f, nil); res.Complete {
			t.Errorf("%s accepted", name)
		}
	}
}

// Several individually valid compressed trees that together inflate past the
// aggregate budget: each is under MaxDelta and the proof is tiny, so only a
// running total can refuse it. The refusal must come while inflating, before
// anything is hashed or parsed.
func TestAggregateInflationIsBoundedWhileInflating(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	b := wire(t, a)
	each := MaxInflated/2 - (1 << 20) // 3 of these exceed MaxInflated, 1 does not
	one := base64.StdEncoding.EncodeToString(deflateBest(make([]byte, each)))
	b.HeadTrees = []string{one, one, one}
	if n, _ := payloadSize(b); n > MaxPayload {
		t.Fatalf("the proof must fit the payload cap to reach inflation: %d bytes", n)
	}
	res := Verify(b, f, nil)
	if res.Complete || res.Reason != ReasonTooLarge {
		t.Fatalf("%v", res)
	}
	// One of them alone is a tree the walk never asked for: not too large.
	b.HeadTrees = []string{one}
	if res := Verify(b, f, nil); res.Reason == ReasonTooLarge {
		t.Fatalf("one tree under the budget was refused as too large: %v", res)
	}
}

// Pack trees count against the same budget as the attestation's own.
func TestPackTreesShareTheInflationBudget(t *testing.T) {
	h := newHistory(t)
	a, f, _ := h.mint(t, h.m)
	b := wire(t, a)
	one := base64.StdEncoding.EncodeToString(deflateBest(make([]byte, MaxInflated/2)))
	b.HeadTrees = []string{one}
	pack := [][]byte{make([]byte, MaxInflated/2+1)}
	if res := Verify(b, f, pack); res.Reason != ReasonTooLarge {
		t.Fatalf("%v", res)
	}
}

// deflateBest is the smallest zlib stream for b: the shape of a bomb.
func deflateBest(b []byte) []byte {
	var buf bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}
