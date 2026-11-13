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
	"errors"
	"sort"
	"unicode/utf8"
)

// Budgets, the same bounds the Pushgate observation uses. Over any of them the
// answer is too_large (incomplete). A list is never cut short.
const (
	MaxChanges   = 200_000
	MaxEntries   = 2_000_000
	MaxPathBytes = 64 << 20
	MaxPath      = 4096
	// MaxDelta bounds the inflated delta stream.
	MaxDelta = 16 << 20
	// MaxInflated bounds everything one verification inflates or is handed:
	// the delta, the attestation's head trees and the pack's, together.
	MaxInflated = 32 << 20
	// MaxHashBytes bounds the bytes the walk serializes and hashes. A subtree
	// can be named under many parents, and each visit rebuilds and hashes the
	// whole directory, so the entry count alone does not bound the work.
	MaxHashBytes = 256 << 20
)

// Delta ops. The delta turns the HEAD entries of a directory into its BASE
// entries.
const (
	opAdd byte = 1 // base has it, head does not
	opDel byte = 2 // head has it, base does not
	opSet byte = 3 // both have it and differ; carries the BASE entry
)

// Change is one changed leaf. Statuses are A, M, D, R, T. Modes and ids are
// the octal and lowercase hex a git tree spells them in, "" when absent.
type Change struct {
	Status  string
	Path    string
	OldPath string
	OldMode string
	NewMode string
	OldOID  string
	NewOID  string
}

// HeadTrees are the head-side trees the walk may read, by the id they hash to.
type HeadTrees struct {
	raw    map[OID][]byte
	parsed map[OID][]Entry
}

// LoadHeadTrees hashes every tree and indexes it by the id it hashes to. A
// claimed id is never taken from the caller, so a forged tree is stored under
// its own id, where no walk will ask for it.
func LoadHeadTrees(raws [][]byte) (*HeadTrees, error) {
	h := &HeadTrees{raw: map[OID][]byte{}, parsed: map[OID][]Entry{}}
	total := 0
	for _, r := range raws {
		// Loading hashes and copies every supplied tree, used or not, so the
		// bytes are bounded here, before the first hash.
		if total += len(r); total > MaxHashBytes {
			return nil, fail(ReasonTooLarge, "head trees are over %d bytes", MaxHashBytes)
		}
		id, err := HashTree(r)
		if err != nil {
			return nil, err
		}
		// Keep a private copy: the caller may reuse its buffer, and bytes parsed
		// later under an id verified now must be the bytes that were hashed.
		h.raw[id] = append([]byte(nil), r...)
	}
	return h, nil
}

func (h *HeadTrees) tree(id OID) ([]Entry, error) {
	if e, ok := h.parsed[id]; ok {
		return e, nil
	}
	r, ok := h.raw[id]
	if !ok {
		return nil, fail(ReasonHeadTreeMiss, "head tree %s is in neither the pack nor the attestation", id)
	}
	e, err := ParseTree(r)
	if err != nil {
		return nil, err
	}
	h.parsed[id] = e
	return e, nil
}

// stream reads the delta.
type stream struct {
	b   []byte
	pos int
}

func (s *stream) uvarint() (uint64, error) {
	v, n := binary.Uvarint(s.b[s.pos:])
	if n <= 0 || n != len(binary.AppendUvarint(nil, v)) {
		return 0, fail(ReasonDeltaMismatch, "bad or non-canonical varint at byte %d", s.pos)
	}
	s.pos += n
	return v, nil
}

func (s *stream) take(n uint64) ([]byte, error) {
	// pos never passes len(b), so the subtraction is not negative and n fits
	// an int once it is no larger than what is left.
	if left := len(s.b) - s.pos; left < 0 || n > uint64(left) { //nolint:gosec // left is checked non-negative on this line
		return nil, fail(ReasonDeltaMismatch, "delta ends inside a field at byte %d", s.pos)
	}
	end := s.pos + int(n) //nolint:gosec // n <= len(b)-pos, checked above
	out := s.b[s.pos:end]
	s.pos = end
	return out, nil
}

func (s *stream) byte() (byte, error) {
	b, err := s.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

// walk is one verification: the delta cursor, the head trees and the output.
type walk struct {
	s         *stream
	head      func(OID) ([]Entry, error)
	out       []Change
	entries   int
	pathBytes int
	hashed    int
}

// Walk proves the changes between two root trees. delta is the inflated
// stream, heads the head-side trees, and the roots are facts the caller
// established elsewhere. The answer is the exact set of leaves that differ, or
// a failure whose reason Reason reports. The delta must be consumed exactly.
func Walk(delta []byte, baseTree, headTree OID, heads *HeadTrees) ([]Change, error) {
	return walkWith(delta, baseTree, headTree, heads.tree)
}

func walkWith(delta []byte, baseTree, headTree OID, head func(OID) ([]Entry, error)) ([]Change, error) {
	if len(delta) > MaxDelta {
		return nil, fail(ReasonTooLarge, "delta is over %d bytes", MaxDelta)
	}
	w := &walk{s: &stream{b: delta}, head: head}
	if baseTree != headTree {
		if err := w.pair("", baseTree, headTree); err != nil {
			return nil, err
		}
	}
	if w.s.pos != len(delta) {
		return nil, fail(ReasonDeltaMismatch, "%d delta bytes left over", len(delta)-w.s.pos)
	}
	out := pairRenames(w.out)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	for i := 1; i < len(out); i++ {
		if out[i].Path == out[i-1].Path {
			return nil, fail(ReasonObjectMalform, "path %q appears twice", out[i].Path)
		}
	}
	return out, nil
}

// Reason splits a Walk error into its reason and detail. Anything that is not
// a failure is reported as object_malformed: unknown is never a pass.
func Reason(err error) (reason, detail string) {
	var f *failure
	if errors.As(err, &f) {
		return f.reason, f.detail
	}
	return ReasonObjectMalform, err.Error()
}

type op struct {
	code byte
	name string
	ent  Entry // the base entry, for add and set
}

func (w *walk) readOp() (op, error) {
	var o op
	var err error
	if o.code, err = w.s.byte(); err != nil {
		return o, err
	}
	if o.code < opAdd || o.code > opSet {
		return o, fail(ReasonDeltaMismatch, "unknown op %d", o.code)
	}
	n, err := w.s.uvarint()
	if err != nil {
		return o, err
	}
	nb, err := w.s.take(n)
	if err != nil {
		return o, err
	}
	o.name = string(nb)
	if err := validName(o.name); err != nil {
		return o, fail(ReasonObjectMalform, "%v", err)
	}
	if o.code == opDel {
		return o, nil
	}
	mc, err := w.s.byte()
	if err != nil {
		return o, err
	}
	if int(mc) >= len(modeCodes) {
		return o, fail(ReasonDeltaMismatch, "unknown mode code %d", mc)
	}
	idb, err := w.s.take(20)
	if err != nil {
		return o, err
	}
	o.ent = Entry{Name: o.name, Mode: modeCodes[mc]}
	copy(o.ent.OID[:], idb)
	return o, nil
}

func (w *walk) count(n int) error {
	if w.entries += n; w.entries > MaxEntries {
		return fail(ReasonTooLarge, "more than %d tree entries along the changed paths", MaxEntries)
	}
	return nil
}

func deep(prefix string) error {
	if len(prefix) >= MaxPath {
		return fail(ReasonPathUnrepr, "a tree path is longer than %d bytes", MaxPath)
	}
	return nil
}

// pair walks a directory that exists on both sides with different ids.
func (w *walk) pair(prefix string, baseID, headID OID) error {
	if err := deep(prefix); err != nil {
		return err
	}
	headEntries, err := w.head(headID)
	if err != nil {
		return err
	}
	// Every head entry is copied, sorted and hashed below, so it is charged
	// here, not only the delta's ops: a wide directory repeated under many
	// names with one changed leaf each is the same work as a wide diff.
	if err := w.count(len(headEntries)); err != nil {
		return err
	}
	n, err := w.s.uvarint()
	if err != nil {
		return err
	}
	if n == 0 {
		return fail(ReasonDeltaMismatch, "%q: a whole-tree record where an entry record belongs", prefix)
	}
	if n > MaxEntries {
		return fail(ReasonTooLarge, "more than %d tree entries along the changed paths", MaxEntries)
	}
	if err := w.count(int(n)); err != nil { //nolint:gosec // n <= MaxEntries, checked above
		return err
	}
	heads := make(map[string]Entry, len(headEntries))
	for _, e := range headEntries {
		heads[e.Name] = e
	}
	ops, base, err := w.readOps(prefix, int(n), heads) //nolint:gosec // n <= MaxEntries, checked above
	if err != nil {
		return err
	}
	if err := w.rebuiltMatches(prefix, base, baseID); err != nil {
		return err
	}
	for _, o := range ops {
		var be, he *Entry
		if o.code != opDel {
			e := o.ent
			be = &e
		}
		if o.code != opAdd {
			e := heads[o.name]
			he = &e
		}
		if err := w.entry(prefix, o.name, be, he); err != nil {
			return err
		}
	}
	return nil
}

// readOps reads n ops, requires them strictly sorted and minimal against the
// head entries, and applies them: the second result is the rebuilt base tree.
func (w *walk) readOps(prefix string, n int, heads map[string]Entry) ([]op, map[string]Entry, error) {
	base := make(map[string]Entry, len(heads))
	for k, e := range heads {
		base[k] = e
	}
	ops := make([]op, 0, min(n, 1024))
	for i := 0; i < n; i++ {
		o, err := w.readOp()
		if err != nil {
			return nil, nil, err
		}
		if i > 0 && o.name <= ops[i-1].name {
			return nil, nil, fail(ReasonDeltaMismatch, "%q: ops are not strictly sorted at %q", prefix, o.name)
		}
		he, inHead := heads[o.name]
		switch {
		case o.code == opAdd && inHead:
			return nil, nil, fail(ReasonDeltaMismatch, "%q: add of %q, which the head has", prefix, o.name)
		case o.code != opAdd && !inHead:
			return nil, nil, fail(ReasonDeltaMismatch, "%q: change of %q, which the head lacks", prefix, o.name)
		case o.code == opSet && o.ent == he:
			return nil, nil, fail(ReasonDeltaMismatch, "%q: set of %q to the head's own entry", prefix, o.name)
		}
		if o.code == opDel {
			delete(base, o.name)
		} else {
			base[o.name] = o.ent
		}
		ops = append(ops, o)
	}
	return ops, base, nil
}

// rebuiltMatches hashes the rebuilt base tree and requires the id its parent
// (or the base commit) names. The bytes it serializes are charged first.
func (w *walk) rebuiltMatches(prefix string, base map[string]Entry, want OID) error {
	rebuilt := make([]Entry, 0, len(base))
	size := 0
	for _, e := range base {
		rebuilt = append(rebuilt, e)
		size += len(e.Mode) + len(e.Name) + 22 // mode, space, name, NUL, 20-byte id
	}
	if err := w.charge(size); err != nil {
		return err
	}
	id, err := HashTree(SerializeTree(rebuilt))
	if err != nil {
		return err
	}
	if id != want {
		return fail(ReasonDeltaMismatch, "%q: rebuilt base tree hashes to %s, want %s", prefix, id, want)
	}
	return nil
}

// charge counts bytes about to be serialized or hashed against MaxHashBytes.
func (w *walk) charge(n int) error {
	if w.hashed += n; w.hashed > MaxHashBytes {
		return fail(ReasonTooLarge, "more than %d bytes hashed along the changed paths", MaxHashBytes)
	}
	return nil
}

// entry reports one differing name: its base entry, its head entry, or both.
func (w *walk) entry(prefix, name string, be, he *Entry) error {
	path := prefix + name
	if be != nil && he != nil && be.IsTree() && he.IsTree() {
		return w.pair(path+"/", be.OID, he.OID)
	}
	if be != nil && be.IsTree() {
		if err := w.baseOnly(path+"/", be.OID); err != nil {
			return err
		}
	}
	if he != nil && he.IsTree() {
		if err := w.headOnly(path+"/", he.OID); err != nil {
			return err
		}
	}
	return w.leafPair(path, be, he)
}

// leafPair emits the change between the two sides' leaves, ignoring a side
// that is a directory (its files were reported by baseOnly or headOnly).
func (w *walk) leafPair(path string, be, he *Entry) error {
	var o, n Entry
	if be != nil && !be.IsTree() {
		o = *be
	}
	if he != nil && !he.IsTree() {
		n = *he
	}
	switch {
	case o.Mode != "" && n.Mode != "":
		st := "M"
		if Kind(o.Mode) != Kind(n.Mode) {
			st = "T"
		}
		return w.leaf(st, path, o, n)
	case o.Mode != "":
		return w.leaf("D", path, o, Entry{})
	case n.Mode != "":
		return w.leaf("A", path, Entry{}, n)
	}
	return nil
}

// baseOnly lists a directory the push deleted: the delta carries it whole.
func (w *walk) baseOnly(prefix string, id OID) error {
	if err := deep(prefix); err != nil {
		return err
	}
	n, err := w.s.uvarint()
	if err != nil {
		return err
	}
	if n != 0 {
		return fail(ReasonDeltaMismatch, "%q: an entry record where a whole-tree record belongs", prefix)
	}
	ln, err := w.s.uvarint()
	if err != nil {
		return err
	}
	raw, err := w.s.take(ln)
	if err != nil {
		return err
	}
	if err := w.charge(len(raw)); err != nil {
		return err
	}
	got, err := HashTree(raw)
	if err != nil {
		return err
	}
	if got != id {
		return fail(ReasonDeltaMismatch, "%q: whole base tree hashes to %s, want %s", prefix, got, id)
	}
	entries, err := ParseTree(raw)
	if err != nil {
		return err
	}
	if err := w.count(len(entries)); err != nil {
		return err
	}
	for _, e := range entries {
		if err := w.entry(prefix, e.Name, &e, nil); err != nil {
			return err
		}
	}
	return nil
}

// headOnly lists a directory the push added, from the head trees alone.
func (w *walk) headOnly(prefix string, id OID) error {
	if err := deep(prefix); err != nil {
		return err
	}
	entries, err := w.head(id)
	if err != nil {
		return err
	}
	if err := w.count(len(entries)); err != nil {
		return err
	}
	for _, e := range entries {
		if err := w.entry(prefix, e.Name, nil, &e); err != nil {
			return err
		}
	}
	return nil
}

func (w *walk) leaf(status, path string, o, n Entry) error {
	if len(w.out) >= MaxChanges {
		return fail(ReasonTooLarge, "more than %d changed paths", MaxChanges)
	}
	if len(path) > MaxPath || !utf8.ValidString(path) {
		return fail(ReasonPathUnrepr, "a path is not UTF-8 within %d bytes", MaxPath)
	}
	if w.pathBytes += len(path); w.pathBytes > MaxPathBytes {
		return fail(ReasonTooLarge, "the changed paths name more than %d bytes", MaxPathBytes)
	}
	c := Change{Status: status, Path: path}
	if o.Mode != "" {
		c.OldMode, c.OldOID = o.Mode, o.OID.String()
	}
	if n.Mode != "" {
		c.NewMode, c.NewOID = n.Mode, n.OID.String()
	}
	w.out = append(w.out, c)
	return nil
}

// pairRenames turns a delete and an add of identical content and kind into one
// R naming both paths: within one (oid, kind), deleted and added paths are each
// sorted and paired in order. It is the rule of the Pushgate observation
// (observeddiff.go under the edge git worker), so the proof and the forge-read
// list name renames alike.
func pairRenames(in []Change) []Change {
	type key struct{ oid, kind string }
	dels, adds := map[key][]int{}, map[key][]int{}
	for i, c := range in {
		switch c.Status {
		case "D":
			k := key{c.OldOID, Kind(c.OldMode)}
			dels[k] = append(dels[k], i)
		case "A":
			k := key{c.NewOID, Kind(c.NewMode)}
			adds[k] = append(adds[k], i)
		}
	}
	drop := map[int]bool{}
	for k, d := range dels {
		a := adds[k]
		if len(a) == 0 || k.kind == "gitlink" {
			continue
		}
		sort.Slice(d, func(i, j int) bool { return in[d[i]].Path < in[d[j]].Path })
		sort.Slice(a, func(i, j int) bool { return in[a[i]].Path < in[a[j]].Path })
		for i := 0; i < len(d) && i < len(a); i++ {
			del, add := in[d[i]], in[a[i]]
			in[a[i]] = Change{Status: "R", Path: add.Path, OldPath: del.Path,
				OldMode: del.OldMode, OldOID: del.OldOID, NewMode: add.NewMode, NewOID: add.NewOID}
			drop[d[i]] = true
		}
	}
	out := make([]Change, 0, len(in)-len(drop))
	for i, c := range in {
		if !drop[i] {
			out = append(out, c)
		}
	}
	return out
}
