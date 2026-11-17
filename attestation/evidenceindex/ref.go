package evidenceindex

import (
	"bytes"
	"sort"
	"strconv"
)

// Ref returns the root as a Ref.
func (t *Tape) Ref() Ref { return Ref{t, 0} }

// Field returns the member of an object by decoded key. It does not allocate.
func (n Ref) Field(key string) (Ref, bool) { return n.field([]byte(key)) }

// FieldBytes is Field for a key held as bytes.
func (n Ref) FieldBytes(key []byte) (Ref, bool) { return n.field(key) }

func (n Ref) field(k []byte) (Ref, bool) {
	r := n.rec()
	if r[0]&0xff != kObject {
		return Ref{}, false
	}
	e := n.t.kidx[r[1]+2]
	idx := n.t.kidx[e : e+r[2]]
	j := sort.Search(len(idx), func(j int) bool {
		return bytes.Compare(keyBytes(n.t.src, n.t.recs, idx[j]-1), k) >= 0
	})
	if j < len(idx) && bytes.Equal(keyBytes(n.t.src, n.t.recs, idx[j]-1), k) {
		return Ref{n.t, idx[j]}, true
	}
	return Ref{}, false
}

// Index returns element i of an array. Arrays of at least arrayIdxMin elements
// carry an offset index in the tape, so this is O(1); shorter arrays walk at
// most arrayIdxMin-1 siblings. It does not allocate.
func (n Ref) Index(i int) (Ref, bool) {
	r := n.rec()
	if r[0]&0xff != kArray || i < 0 || i >= int(r[2]) {
		return Ref{}, false
	}
	if r[0]&flagChunked != 0 {
		return n.chunk(i), true
	}
	if e := n.t.kidx[r[1]+2]; e != noIdx {
		return Ref{n.t, n.t.kidx[int(e)+i]}, true
	}
	c := n.i + 1
	for ; i > 0; i-- {
		c = Ref{n.t, c}.next()
	}
	return Ref{n.t, c}, true
}

// Each calls yield for each element of an array in order, stopping when it
// returns false. It does not allocate per element (each step is the previous
// element's skip pointer, whatever its size).
func (n Ref) Each(yield func(i int, v Ref) bool) {
	r := n.rec()
	if r[0]&0xff != kArray {
		return
	}
	if r[0]&flagChunked != 0 {
		for i := 0; i < int(r[2]); i++ {
			if !yield(i, n.chunk(i)) {
				return
			}
		}
		return
	}
	c := n.i + 1
	for i := 0; i < int(r[2]); i++ {
		v := Ref{n.t, c}
		if !yield(i, v) {
			return
		}
		c = v.next()
	}
}

// EachField calls yield for each distinct key of an object in ascending byte
// order of the decoded key, with the key bytes valid only during the call
// (they alias the source unless the key needed unquoting).
func (n Ref) EachField(yield func(key []byte, v Ref) bool) {
	r := n.rec()
	if r[0]&0xff != kObject {
		return
	}
	e := n.t.kidx[r[1]+2]
	for _, v := range n.t.kidx[e : e+r[2]] {
		if !yield(keyBytes(n.t.src, n.t.recs, v-1), Ref{n.t, v}) {
			return
		}
	}
}

// Text returns a number's literal text, or a string's decoded bytes, without
// copying when the string has no escapes and valid UTF-8 (the slice then
// aliases the source and must not be modified).
func (n Ref) Text() ([]byte, bool) {
	r := n.rec()
	switch r[0] & 0xff {
	case kNumber:
		return n.t.src[r[1] : r[1]+r[2] : r[1]+r[2]], true
	case kString:
		return keyBytes(n.t.src, n.t.recs, n.i), true
	}
	return nil, false
}

// Int64 parses a number's literal text as a base-10 integer; ok is false for
// anything else (fractions, exponents, overflow, non-numbers), leaving the
// caller to fall back to Scalar.
func (n Ref) Int64() (int64, bool) {
	if n.rec()[0]&0xff != kNumber {
		return 0, false
	}
	b, _ := n.Text()
	v, err := strconv.ParseInt(string(b), 10, 64)
	return v, err == nil
}

// chunk indexes element i of a chunked array into its own small tape. The
// element's source is a slice of this tape's, already validated as part of the
// whole, so the build cannot fail; a tape that was not (a forged one) is caught
// by Validate before use.
func (n Ref) chunk(i int) Ref {
	e := int(n.t.kidx[n.rec()[1]+2])
	sub := n.t.src[n.t.kidx[e+2*i]:n.t.kidx[e+2*i+1]]
	return Ref{buildValid(sub, n.t.opts, n.chunkDepth()), 0}
}

// chunkDepth is the absolute nesting depth of the chunked array n, which its
// element tapes start from.
func (n Ref) chunkDepth() int { return int(n.rec()[0]&depthMask) >> depthShift }
