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
	"encoding/binary"
	"sort"
)

// TreeReader answers the raw bytes of a tree object (no header) by id.
type TreeReader interface {
	Tree(id OID) ([]byte, error)
}

// Built is what a minter derives from a repository.
type Built struct {
	// Delta is the raw (inflated) stream.
	Delta []byte
	// Changes is what Walk answers for Delta. The encoder runs the verifier
	// on its own output, so the two cannot differ.
	Changes []Change
	// HeadTrees are the ids of the head trees the walk reads, raw trees
	// included, in the order first read. A minter ships the ones the pushed
	// pack will not contain.
	HeadTrees []OID
}

type encoder struct {
	src TreeReader
	buf []byte
	// entries counts every tree entry read, and limit bounds it: the budgets
	// are enforced while encoding, not after, because a small tree DAG can
	// expand to gigabytes (a shared subtree under many names, deleted).
	entries, limit int
}

// Encode writes the minimal delta of baseTree against headTree and proves it
// by walking it. A repository that cannot answer a tree, or a tree outside the
// strict grammar, is an error: the minter then signs an incomplete attestation.
func Encode(src TreeReader, baseTree, headTree OID) (*Built, error) {
	return encodeWith(src, baseTree, headTree, MaxEntries)
}

// encodeWith is Encode with the encoder's entry budget named, so a test can
// build a delta the walk's own budget must refuse.
func encodeWith(src TreeReader, baseTree, headTree OID, limit int) (*Built, error) {
	e := &encoder{src: src, limit: limit}
	if baseTree != headTree {
		if err := e.pair(baseTree, headTree); err != nil {
			return nil, err
		}
	}
	var seen []OID
	var readErr error
	head := func(id OID) ([]Entry, error) {
		raw, err := src.Tree(id)
		if err != nil {
			readErr = err
			return nil, err
		}
		if got, err := HashTree(raw); err != nil || got != id {
			return nil, fail(ReasonObjectMalform, "tree %s does not hash to its id", id)
		}
		seen = append(seen, id)
		return ParseTree(raw)
	}
	changes, err := walkWith(e.buf, baseTree, headTree, head)
	if err != nil {
		if readErr != nil {
			return nil, readErr
		}
		return nil, err
	}
	return &Built{Delta: e.buf, Changes: changes, HeadTrees: dedupe(seen)}, nil
}

func dedupe(in []OID) []OID {
	seen := map[OID]bool{}
	var out []OID
	for _, id := range in {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (e *encoder) read(id OID) ([]Entry, []byte, error) {
	if len(e.buf) > MaxDelta {
		return nil, nil, fail(ReasonTooLarge, "the delta is over %d bytes", MaxDelta)
	}
	raw, err := e.src.Tree(id)
	if err != nil {
		return nil, nil, err
	}
	if e.entries += len(raw) / 24; e.entries > e.limit { // 24 bytes is the least a tree entry takes
		return nil, nil, fail(ReasonTooLarge, "more than %d tree entries along the changed paths", e.limit)
	}
	if got, err := HashTree(raw); err != nil || got != id {
		return nil, nil, fail(ReasonObjectMalform, "tree %s does not hash to its id", id)
	}
	ents, err := ParseTree(raw)
	return ents, raw, err
}

func (e *encoder) uvarint(v uint64) { e.buf = binary.AppendUvarint(e.buf, v) }

func (e *encoder) pair(baseID, headID OID) error {
	be, _, err := e.read(baseID)
	if err != nil {
		return err
	}
	he, _, err := e.read(headID)
	if err != nil {
		return err
	}
	bm, hm, differing := differences(be, he)
	e.uvarint(uint64(len(differing)))
	for _, n := range differing {
		b, inB := bm[n]
		_, inH := hm[n]
		code := opSet
		switch {
		case !inH:
			code = opAdd
		case !inB:
			code = opDel
		}
		e.buf = append(e.buf, code)
		e.uvarint(uint64(len(n)))
		e.buf = append(e.buf, n...)
		if code != opDel {
			mc, _ := modeCode(b.Mode)
			e.buf = append(e.buf, mc)
			e.buf = append(e.buf, b.OID[:]...)
		}
	}
	for _, n := range differing {
		if err := e.child(bm[n], hm[n], n); err != nil {
			return err
		}
	}
	return nil
}

// differences indexes both sides by name and lists, sorted, the names whose
// entries differ.
func differences(be, he []Entry) (bm, hm map[string]Entry, differing []string) {
	bm, hm = make(map[string]Entry, len(be)), make(map[string]Entry, len(he))
	names := map[string]bool{}
	for _, x := range be {
		bm[x.Name], names[x.Name] = x, true
	}
	for _, x := range he {
		hm[x.Name], names[x.Name] = x, true
	}
	for n := range names {
		if bm[n] != hm[n] {
			differing = append(differing, n)
		}
	}
	sort.Strings(differing)
	return bm, hm, differing
}

// child writes the record a differing name owes after its parent's ops: a
// pair record when both sides are directories, a whole-tree record when only
// the base side is one, nothing otherwise.
func (e *encoder) child(b, h Entry, name string) error {
	switch {
	case b.Name == "": // no base entry
		return nil
	case b.IsTree() && h.IsTree() && h.Name == name:
		return e.pair(b.OID, h.OID)
	case b.IsTree():
		return e.whole(b.OID)
	}
	return nil
}

// whole writes a base-only directory and every directory below it.
func (e *encoder) whole(id OID) error {
	ents, raw, err := e.read(id)
	if err != nil {
		return err
	}
	e.uvarint(0)
	e.uvarint(uint64(len(raw)))
	e.buf = append(e.buf, raw...)
	for _, x := range ents {
		if x.IsTree() {
			if err := e.whole(x.OID); err != nil {
				return err
			}
		}
	}
	return nil
}
