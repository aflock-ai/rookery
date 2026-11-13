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
	"io"
)

// Name and Type identify the attestor and its predicate.
const (
	Name = "git-changes"
	Type = "https://aflock.ai/attestations/git-changes/v0.1"
)

// MaxPayload caps the predicate as JSON. Over it the minter signs an
// incomplete attestation and the verifier refuses one (too_large).
const MaxPayload = 64 << 10

// HashSHA1 is the only object format the proof supports.
const HashSHA1 = "sha1"

// Statuses of the attestation itself.
const (
	StatusComplete   = "complete"
	StatusIncomplete = "incomplete"
)

// Delta flag byte: how the stream that follows is stored.
const (
	flagRaw  byte = 0
	flagZlib byte = 1
)

// Attestation is the git-changes/v0.1 predicate. Every field is a claim; the
// verifier checks each against facts it gets elsewhere and against the hashes
// of the trees. The signature adds provenance, never correctness.
type Attestation struct {
	Version  int    `json:"version"`
	Hash     string `json:"hash"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Commit   string `json:"commit"`
	Tree     string `json:"tree"`
	Base     string `json:"base,omitempty"`
	BaseTree string `json:"base_tree,omitempty"`
	// Target is diagnostic: what the minter thought the target was. The
	// verifier never reads it for a decision.
	Target    *Target      `json:"target,omitempty"`
	Changes   []WireChange `json:"changes"`
	Delta     string       `json:"delta,omitempty"`
	HeadTrees []string     `json:"head_trees"`
}

// Target is the branch and tip the minter judged against.
type Target struct {
	Ref string `json:"ref"`
	Tip string `json:"tip"`
}

// WireChange is a change as the attestation lists it: path, old path for a
// rename, status. Modes and ids are recomputed from the trees.
type WireChange struct {
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	Status  string `json:"status"`
}

// Facts are what the verifier knows from somewhere the attestation does not
// control: the pushed commit and its tree, and the base the forge's
// merge-base rule picked and its tree.
type Facts struct {
	Commit     OID
	CommitTree OID
	Base       OID
	BaseTree   OID
}

// Result is the verification. Complete is false by default: every path that
// does not end in a proof is Incomplete with a Reason.
type Result struct {
	Complete bool
	Reason   string
	Detail   string
	Changes  []Change
}

func incomplete(err error) Result {
	r, d := Reason(err)
	return Result{Reason: r, Detail: d}
}

// Verify checks an attestation against the facts and the head trees the pack
// supplied, which are hashed here along with the attestation's own. The result
// is Complete only when the attested list equals, exactly, the list recomputed
// from the trees.
func Verify(att *Attestation, facts Facts, packTrees [][]byte) Result {
	if att == nil {
		return incomplete(fail(ReasonTypeUnknown, "no attestation"))
	}
	if att.Version != 1 {
		return incomplete(fail(ReasonTypeUnknown, "version %d", att.Version))
	}
	if att.Hash != HashSHA1 {
		return incomplete(fail(ReasonUnsupported, "hash %q", att.Hash))
	}
	if att.Status != StatusComplete {
		return incomplete(fail(ReasonAttIncomplete, "the minter signed %q (%q)", att.Status, att.Reason))
	}
	if n, err := payloadSize(att); err != nil || n > MaxPayload {
		return incomplete(fail(ReasonTooLarge, "the predicate is over %d bytes", MaxPayload))
	}
	if err := matchFacts(att, facts); err != nil {
		return incomplete(err)
	}
	delta, heads, err := loadProof(att, packTrees)
	if err != nil {
		return incomplete(err)
	}
	changes, err := Walk(delta, facts.BaseTree, facts.CommitTree, heads)
	if err != nil {
		return incomplete(err)
	}
	if err := sameList(att.Changes, changes); err != nil {
		return incomplete(err)
	}
	return Result{Complete: true, Changes: changes}
}

// loadProof inflates the delta and the attestation's head trees and loads them
// with the pack's. One budget covers everything this verification is handed or
// inflates: it is spent as the bytes arrive, so a bomb is refused while it
// inflates, before anything is hashed or parsed.
func loadProof(att *Attestation, packTrees [][]byte) ([]byte, *HeadTrees, error) {
	room := &inflateBudget{left: MaxInflated}
	raws := make([][]byte, 0, len(packTrees)+len(att.HeadTrees))
	for _, p := range packTrees {
		if err := room.spend(len(p)); err != nil {
			return nil, nil, err
		}
		raws = append(raws, p)
	}
	delta, err := inflateDelta(att.Delta, room)
	if err != nil {
		return nil, nil, err
	}
	for _, h := range att.HeadTrees {
		raw, err := inflateTree(h, room)
		if err != nil {
			return nil, nil, err
		}
		raws = append(raws, raw)
	}
	heads, err := LoadHeadTrees(raws)
	return delta, heads, err
}

func matchFacts(att *Attestation, f Facts) error {
	for _, c := range []struct {
		name, claim string
		fact        OID
		reason      string
	}{
		{"commit", att.Commit, f.Commit, ReasonCommitMismatch},
		{"tree", att.Tree, f.CommitTree, ReasonCommitMismatch},
		{"base", att.Base, f.Base, ReasonBaseMismatch},
		{"base_tree", att.BaseTree, f.BaseTree, ReasonBaseMismatch},
	} {
		if c.claim != c.fact.String() {
			return fail(c.reason, "the attestation's %s is %q, the facts say %s", c.name, c.claim, c.fact)
		}
	}
	return nil
}

// sameList requires the attested list to equal the recomputed one: same
// length, same order, same fields. Dropping auth/x from the attested list is
// this check failing.
func sameList(att []WireChange, got []Change) error {
	if len(att) != len(got) {
		return fail(ReasonListMismatch, "the attestation lists %d changes, the trees differ in %d", len(att), len(got))
	}
	for i, c := range got {
		if att[i] != (WireChange{Path: c.Path, OldPath: c.OldPath, Status: c.Status}) {
			return fail(ReasonListMismatch, "change %d: the attestation says %+v, the trees say %s %q", i, att[i], c.Status, c.Path)
		}
	}
	return nil
}

func payloadSize(att *Attestation) (int, error) {
	b, err := json.Marshal(att)
	return len(b), err
}

// inflateDelta decodes the delta field: base64, then a flag byte, then the
// stream, zlib-compressed when the flag says so. Inflation is bounded.
func inflateDelta(s string, room *inflateBudget) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, fail(ReasonDeltaMismatch, "the delta is not base64 with a flag byte")
	}
	switch b[0] {
	case flagRaw:
		if err := room.spend(len(b) - 1); err != nil {
			return nil, err
		}
		return b[1:], nil
	case flagZlib:
		return inflate(b[1:], room)
	}
	return nil, fail(ReasonDeltaMismatch, "unknown delta flag %d", b[0])
}

func inflateTree(s string, room *inflateBudget) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fail(ReasonObjectMalform, "a head tree is not base64")
	}
	return inflate(b, room)
}

// inflateBudget is the bytes a verification may still take in.
type inflateBudget struct{ left int }

func (r *inflateBudget) spend(n int) error {
	if n > r.left {
		return fail(ReasonTooLarge, "more than %d bytes of trees and delta", MaxInflated)
	}
	r.left -= n
	return nil
}

// inflate reads at most one item's limit and at most what is left of the
// shared budget, and stops reading the moment either is passed.
func inflate(b []byte, room *inflateBudget) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fail(ReasonDeltaMismatch, "not zlib: %v", err)
	}
	defer func() { _ = zr.Close() }()
	limit := min(MaxDelta, room.left)
	out, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if err != nil {
		return nil, fail(ReasonDeltaMismatch, "zlib: %v", err)
	}
	if len(out) > limit {
		return nil, fail(ReasonTooLarge, "inflates past %d bytes", limit)
	}
	return out, room.spend(len(out))
}

func deflate(b []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

// NewIncomplete is the honest "I could not": a signed attestation that proves
// nothing and says why. Fail closed.
func NewIncomplete(commit, tree OID, reason string) *Attestation {
	return &Attestation{Version: 1, Hash: HashSHA1, Status: StatusIncomplete, Reason: reason,
		Commit: commit.String(), Tree: tree.String(), Changes: []WireChange{}, HeadTrees: []string{}}
}

// Assemble builds the attestation for facts from a Built. carry holds the raw
// head trees the pushed pack will not contain (the minter's prediction; a
// wrong one fails closed at verification). Over MaxPayload the result is an
// incomplete attestation with reason too_large.
func Assemble(f Facts, target *Target, b *Built, carry [][]byte) *Attestation {
	a := &Attestation{Version: 1, Hash: HashSHA1, Status: StatusComplete,
		Commit: f.Commit.String(), Tree: f.CommitTree.String(),
		Base: f.Base.String(), BaseTree: f.BaseTree.String(),
		Target: target, Changes: make([]WireChange, 0, len(b.Changes)), HeadTrees: []string{}}
	for _, c := range b.Changes {
		a.Changes = append(a.Changes, WireChange{Path: c.Path, OldPath: c.OldPath, Status: c.Status})
	}
	if len(b.Delta) > 0 {
		body := append([]byte{flagRaw}, b.Delta...)
		if z := append([]byte{flagZlib}, deflate(b.Delta)...); len(z) < len(body) {
			body = z
		}
		a.Delta = base64.StdEncoding.EncodeToString(body)
	}
	for _, raw := range carry {
		a.HeadTrees = append(a.HeadTrees, base64.StdEncoding.EncodeToString(deflate(raw)))
	}
	if n, err := payloadSize(a); err != nil || n > MaxPayload {
		return NewIncomplete(f.Commit, f.CommitTree, ReasonTooLarge)
	}
	return a
}

// String is for logs.
func (r Result) String() string {
	if r.Complete {
		return fmt.Sprintf("complete, %d changes", len(r.Changes))
	}
	return fmt.Sprintf("incomplete: %s (%s)", r.Reason, r.Detail)
}
