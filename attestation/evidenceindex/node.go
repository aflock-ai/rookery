package evidenceindex

import (
	"bytes"
	"encoding/json"
	"sort"
)

// Kind is the JSON type of a Node.
type Kind uint8

const (
	KindNull Kind = iota
	KindBool
	KindNumber
	KindString
	KindArray
	KindObject
)

// Node is an immutable view of one JSON value. Implementations: a tape
// reference (TapeInput) and a wrapper over generic Go values (MapInput).
// Object member order is not defined; Keys yields distinct decoded keys in
// ascending byte order for both implementations.
type Node interface {
	Kind() Kind
	Get(key string) (Node, bool) // objects; ok is false for absent keys and non-objects
	Len() int                    // object: distinct keys; array: elements; else 0
	At(i int) Node               // arrays; nil when i is out of range or not an array
	Keys(yield func(string) bool)
	Scalar() (any, bool) // json.Number / string / bool / nil; ok is false for containers
	Materialize() any    // generic Go value as json.Decoder+UseNumber would produce
}

// Root returns the root node of the tape.
func (t *Tape) Root() Node { return Ref{t, 0} }

// Materialize decodes the whole tape; equal (reflect.DeepEqual) to the
// json.Decoder+UseNumber result for the same source.
func (t *Tape) Materialize() any { return Ref{t, 0}.Materialize() }

// Ref is a tape node as a plain 16-byte value: no interface, no allocation per
// step. It implements Node, and the Ref-returning methods (Field, Index, Each,
// EachField) are the allocation-free way to walk a large tape; the Node methods
// box each result.
type Ref struct {
	t *Tape
	i uint32
}

func (n Ref) rec() []uint32 { return n.t.recs[ro(n.i) : ro(n.i)+recWords] }

func (n Ref) Kind() Kind {
	switch n.rec()[0] & 0xff {
	case kObject:
		return KindObject
	case kArray:
		return KindArray
	case kString:
		return KindString
	case kNumber:
		return KindNumber
	case kTrue, kFalse:
		return KindBool
	}
	return KindNull
}

func (n Ref) Len() int {
	r := n.rec()
	if k := r[0] & 0xff; k == kObject || k == kArray {
		return int(r[2])
	}
	return 0
}

func (n Ref) Get(key string) (Node, bool) {
	r := n.rec()
	if r[0]&0xff != kObject {
		return nil, false
	}
	e := n.t.kidx[r[1]+2]
	idx := n.t.kidx[e : e+r[2]]
	k := []byte(key)
	j := sort.Search(len(idx), func(j int) bool {
		return bytes.Compare(keyBytes(n.t.src, n.t.recs, idx[j]-1), k) >= 0
	})
	if j < len(idx) && bytes.Equal(keyBytes(n.t.src, n.t.recs, idx[j]-1), k) {
		return Ref{n.t, idx[j]}, true
	}
	return nil, false
}

func (n Ref) Keys(yield func(string) bool) {
	r := n.rec()
	if r[0]&0xff != kObject {
		return
	}
	e := n.t.kidx[r[1]+2]
	for _, v := range n.t.kidx[e : e+r[2]] {
		if !yield(string(keyBytes(n.t.src, n.t.recs, v-1))) {
			return
		}
	}
}

func (n Ref) At(i int) Node {
	if v, ok := n.Index(i); ok {
		return v
	}
	return nil
}

func (n Ref) next() uint32 {
	r := n.rec()
	if k := r[0] & 0xff; k == kObject || k == kArray {
		return r[3]
	}
	return n.i + 1
}

func (n Ref) Scalar() (any, bool) {
	r := n.rec()
	switch r[0] & 0xff {
	case kString:
		return string(keyBytes(n.t.src, n.t.recs, n.i)), true
	case kNumber:
		return json.Number(n.t.src[r[1] : r[1]+r[2]]), true
	case kTrue:
		return true, true
	case kFalse:
		return false, true
	case kNull:
		return nil, true
	}
	return nil, false
}

func (n Ref) Materialize() any {
	r := n.rec()
	switch r[0] & 0xff {
	case kObject:
		m := make(map[string]any, r[2])
		// Members in source order so a later duplicate overwrites an earlier one.
		for c := n.i + 1; c < r[3]; {
			vn := Ref{n.t, c + 1}
			m[string(keyBytes(n.t.src, n.t.recs, c))] = vn.Materialize()
			c = vn.next()
		}
		return m
	case kArray:
		a := make([]any, 0, r[2])
		if r[0]&flagChunked != 0 {
			n.Each(func(_ int, v Ref) bool { a = append(a, v.Materialize()); return true })
			return a
		}
		for c := n.i + 1; c < r[3]; {
			cn := Ref{n.t, c}
			a = append(a, cn.Materialize())
			c = cn.next()
		}
		return a
	}
	v, _ := n.Scalar()
	return v
}

// Span returns the verbatim JSON text of a container's subtree (a slice of
// the source, not a copy) and false for scalars. It is what a lazy consumer
// hands to a decoder when it finally needs the subtree.
func (n Ref) Span() ([]byte, bool) {
	r := n.rec()
	if k := r[0] & 0xff; k != kObject && k != kArray {
		return nil, false
	}
	lo, hi := n.t.kidx[r[1]], n.t.kidx[r[1]+1]
	return n.t.src[lo:hi:hi], true // clamped: an append must not write the source
}

// Spanner is implemented by tape nodes. MapInput nodes do not implement it.
type Spanner interface {
	Span() ([]byte, bool)
}
