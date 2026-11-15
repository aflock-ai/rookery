package evidenceindex

import (
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"
)

// ErrCorruptTape is returned by Validate when the tape is not a well-formed
// index of its source.
var ErrCorruptTape = errors.New("evidenceindex: corrupt tape")

const maxDepth = 10001 // encoding/json allows 10000 nested containers

// Validate checks, in one linear pass plus a re-derivation of each object's
// sorted index, that every record and offset is in range, containers nest
// properly, plain strings really are plain, and each index equals what Build
// would produce from the key records. A tape that passes can be read without
// out-of-range access. It does NOT prove the tape describes the source's
// meaning (a forged tape can point at different but in-range spans); a
// persisted tape must additionally be bound to the verified source digest and
// authenticated, or rebuilt from the source.
func (t *Tape) Validate() error {
	if len(t.recs) == 0 || len(t.recs)%recWords != 0 || len(t.src) > MaxSourceLen {
		return ErrCorruptTape
	}
	end, ok := t.check(0, 1)
	if !ok || int(end) != len(t.recs)/recWords {
		return ErrCorruptTape
	}
	return nil
}

func (t *Tape) check(i uint32, depth int) (uint32, bool) {
	nrec := u32(len(t.recs) / recWords)
	if i >= nrec || depth > maxDepth {
		return 0, false
	}
	r := t.recs[ro(i) : ro(i)+recWords]
	switch r[0] & 0xff {
	case kTrue, kFalse, kNull:
		return i + 1, r[0] == r[0]&0xff
	case kNumber:
		return i + 1, r[0] == kNumber && r[2] > 0 && uint64(r[1])+uint64(r[2]) <= uint64(len(t.src))
	case kString:
		return i + 1, t.checkString(r)
	case kArray:
		return t.checkArray(r, i, nrec, depth)
	case kObject:
		return t.checkObject(r, i, nrec, depth)
	}
	return 0, false
}

func (t *Tape) checkString(r []uint32) bool {
	if uint64(r[1])+uint64(r[2]) > uint64(len(t.src)) || (r[0]&^(0xff|flagDecode)) != 0 {
		return false
	}
	raw := t.src[r[1] : r[1]+r[2]]
	plain := !slices.Contains(raw, '\\') && utf8.Valid(raw)
	return validStringBody(raw) && plain == (r[0]&flagDecode == 0)
}

func (t *Tape) checkArray(r []uint32, i, nrec uint32, depth int) (uint32, bool) {
	if r[0]&^depthMask == kArray|flagChunked {
		return t.checkChunked(r, i, nrec)
	}
	if r[0] != kArray || r[3] <= i || r[3] > nrec {
		return 0, false
	}
	var kids []uint32
	c := i + 1
	for n := uint32(0); n < r[2]; n++ {
		kids = append(kids, c)
		var ok bool
		if c, ok = t.check(c, depth+1); !ok {
			return 0, false
		}
	}
	if c != r[3] {
		return 0, false
	}
	e, ok := t.header(r, '[', ']')
	if !ok || (r[2] >= arrayIdxMin) != (e != noIdx) {
		return 0, false
	}
	if e != noIdx && (uint64(e)+uint64(r[2]) > uint64(len(t.kidx)) || !slices.Equal(t.kidx[e:e+r[2]], kids)) {
		return 0, false
	}
	return c, true
}

func (t *Tape) checkObject(r []uint32, i, nrec uint32, depth int) (uint32, bool) {
	if r[0] != kObject || r[3] <= i || r[3] > nrec {
		return 0, false
	}
	var es []entry
	c := i + 1
	for c < r[3] {
		if t.recs[ro(c)]&0xff != kString {
			return 0, false
		}
		if _, ok := t.check(c, depth+1); !ok {
			return 0, false
		}
		es = append(es, entry{key: keyBytes(t.src, t.recs, c), rec: c + 1})
		var ok bool
		if c, ok = t.check(c+1, depth+1); !ok {
			return 0, false
		}
	}
	if c != r[3] {
		return 0, false
	}
	uniq := dedupe(es)
	base, ok := t.header(r, '{', '}')
	if !ok || u32(len(uniq)) != r[2] || uint64(base)+uint64(r[2]) > uint64(len(t.kidx)) {
		return 0, false
	}
	for j, e := range uniq {
		if t.kidx[base+u32(j)] != e.rec {
			return 0, false
		}
	}
	return c, true
}

// header checks a container's kidx header (span inside the source and
// bracketed by the right delimiters) and returns its entries index.
func (t *Tape) header(r []uint32, open, closer byte) (uint32, bool) {
	h := uint64(r[1])
	if h+3 > uint64(len(t.kidx)) {
		return 0, false
	}
	start, end := t.kidx[h], t.kidx[h+1]
	if start >= end || int(end) > len(t.src) || t.src[start] != open || t.src[end-1] != closer {
		return 0, false
	}
	return t.kidx[h+2], true
}

// validStringBody reports whether raw is the inside of a JSON string: no
// unescaped quote or control byte, and every escape complete. unquote relies
// on it.
func validStringBody(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case c < 0x20 || c == '"':
			return false
		case c == '\\':
			i++
			if i >= len(raw) {
				return false
			}
			switch raw[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if getu4(raw[i-1:]) < 0 {
					return false
				}
				i += 4
			default:
				return false
			}
		}
	}
	return true
}

// checkChunked validates a chunked array: the header, that the element spans
// are in range, in order, non-overlapping and bracketed by the array's own
// delimiters, and that each element is a valid single JSON value that indexes
// to a tape that itself validates. Elements are built and dropped one at a
// time, so this holds one element's tape at once.
func (t *Tape) checkChunked(r []uint32, i, nrec uint32) (uint32, bool) {
	if r[3] != i+1 || r[3] > nrec || r[2] == 0 {
		return 0, false
	}
	e, ok := t.header(r, '[', ']')
	if !ok || e == noIdx || uint64(e)+2*uint64(r[2]) > uint64(len(t.kidx)) {
		return 0, false
	}
	prev := t.kidx[r[1]]
	for j := uint32(0); j < r[2]; j++ {
		st, en := t.kidx[e+2*j], t.kidx[e+2*j+1]
		if st <= prev || st >= en || int(en) > len(t.src) || en > t.kidx[r[1]+1] {
			return 0, false
		}
		sub := t.src[st:en]
		if !json.Valid(sub) {
			return 0, false
		}
		m := buildValid(sub, t.opts, int(r[0]&depthMask)>>depthShift)
		if m == nil || m.Validate() != nil {
			return 0, false
		}
		prev = en - 1
	}
	return r[3], true
}
