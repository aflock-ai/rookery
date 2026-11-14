// Package evidenceindex builds a derived, read-only tape over JSON bytes so a
// reader can walk evidence without decoding the parts it never touches.
//
// The tape is a cache of the source bytes, never a source of truth: it holds
// offsets into the source and is only meaningful next to those exact bytes.
// Build accepts exactly the inputs that encoding/json accepts as one JSON
// value, and Materialize returns exactly what json.Decoder with UseNumber
// returns for the same bytes (duplicate keys: last wins; numbers keep their
// literal text; invalid UTF-8 and lone surrogates become U+FFFD).
//
// Callers must feed it the NORMALIZED policy-visible JSON (the typed marshal),
// never the raw signed predicate; see docs/design/planned/verifier-memory-architecture.md, I4.
package evidenceindex

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSourceLen bounds the source so every record index times recWords fits an int
// even on 32-bit targets (a record needs at least one source byte). Larger inputs
// are refused, never truncated.
const MaxSourceLen = 1<<29 - 1

var (
	ErrInvalidJSON = errors.New("evidenceindex: source is not a single valid JSON value")
	ErrTooLarge    = errors.New("evidenceindex: source exceeds MaxSourceLen")
)

// Internal kinds. Records are four uint32 words: [kind|flags<<8, a, b, skip].
//
//	string/number: a=source offset (string: after the quote), b=length
//	object/array:  a=header index into kidx, b=unique key count / element count, skip=next record
//
// A container header in kidx is three words: source start, source end (the
// verbatim JSON text of the subtree is src[start:end]) and the kidx index of
// its entries (noIdx for an array shorter than arrayIdxMin). An object's
// members are (key record, value record) pairs in source order; its entries
// are the value-record index of the LAST occurrence of each distinct decoded
// key, sorted by decoded key bytes. An array's entries are its child records.
const (
	kObject = 1 + iota
	kArray
	kString
	kNumber
	kTrue
	kFalse
	kNull
)

const (
	recWords    = 4
	flagDecode  = 1 << 8 // string needs unquoting (escape or invalid UTF-8)
	noIdx       = ^uint32(0)
	arrayIdxMin = 16 // arrays at least this long get an O(1) At index
)

// Tape is immutable after Build and safe for concurrent readers.
type Tape struct {
	src  []byte
	recs []uint32
	kidx []uint32
}

// SourceLen returns the length of the bytes the tape indexes.
func (t *Tape) SourceLen() int { return len(t.src) }

// Bytes returns the approximate heap held by the tape itself (excluding src).
func (t *Tape) Bytes() int { return 4*cap(t.recs) + 4*cap(t.kidx) }

type entry struct {
	key []byte
	rec uint32 // value record index
}

type builder struct {
	src  []byte
	recs []uint32
	kidx []uint32
	ents []entry
	kids []uint32
}

// Build indexes src. src must not be modified while the Tape is in use.
func Build(src []byte) (*Tape, error) {
	if len(src) > MaxSourceLen {
		return nil, ErrTooLarge
	}
	// json.Valid is the single acceptance oracle: same grammar, same depth limit
	// as the decoder the typed path uses. It does not allocate.
	if !json.Valid(src) {
		return nil, ErrInvalidJSON
	}
	b := &builder{src: src, recs: make([]uint32, 0, recWords*(8+len(src)/16))}
	pos := b.value(skipWS(src, 0))
	if skipWS(src, pos) != len(src) {
		return nil, ErrInvalidJSON
	}
	return &Tape{src: src, recs: fit(b.recs), kidx: fit(b.kidx)}, nil
}

func skipWS(s []byte, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func (b *builder) push(w0, a, n uint32) uint32 {
	i := u32(len(b.recs) / recWords)
	b.recs = append(b.recs, w0, a, n, 0)
	return i
}

// value parses the (already validated) value starting at pos and returns the position after it.
func (b *builder) value(pos int) int {
	s := b.src
	switch s[pos] {
	case '{':
		return b.object(pos)
	case '[':
		return b.array(pos)
	case '"':
		return b.str(pos)
	case 't':
		b.push(kTrue, 0, 0)
		return pos + 4
	case 'f':
		b.push(kFalse, 0, 0)
		return pos + 5
	case 'n':
		b.push(kNull, 0, 0)
		return pos + 4
	default:
		end := pos
		for end < len(s) && s[end] != ',' && s[end] != '}' && s[end] != ']' &&
			s[end] != ' ' && s[end] != '\t' && s[end] != '\n' && s[end] != '\r' {
			end++
		}
		b.push(kNumber, u32(pos), u32(end-pos))
		return end
	}
}

// str records the string at pos (on the opening quote) and returns the position after the closing quote.
func (b *builder) str(pos int) int {
	s := b.src
	i, esc, high := pos+1, false, false
	for s[i] != '"' {
		switch {
		case s[i] == '\\':
			esc = true
			i++ // the escaped byte can never terminate the string
		case s[i] >= utf8.RuneSelf:
			high = true
		}
		i++
	}
	w0 := uint32(kString)
	if esc || (high && !utf8.Valid(s[pos+1:i])) {
		w0 |= flagDecode
	}
	b.push(w0, u32(pos+1), u32(i-pos-1))
	return i + 1
}

func (b *builder) array(pos int) int {
	h := u32(len(b.kidx))
	self := b.push(kArray, h, 0)
	b.kidx = append(b.kidx, u32(pos), 0, noIdx)
	base := len(b.kids)
	pos = skipWS(b.src, pos+1)
	if b.src[pos] == ']' {
		b.kidx[h+1] = u32(pos + 1)
		b.recs[ro(self)+3] = u32(len(b.recs) / recWords)
		return pos + 1
	}
	for {
		b.kids = append(b.kids, u32(len(b.recs)/recWords))
		pos = skipWS(b.src, b.value(skipWS(b.src, pos)))
		if b.src[pos] == ']' {
			pos++
			break
		}
		pos = skipWS(b.src, pos+1) // ','
	}
	n := len(b.kids) - base
	if n >= arrayIdxMin {
		b.kidx[h+2] = u32(len(b.kidx))
		b.kidx = append(b.kidx, b.kids[base:]...)
	}
	b.kidx[h+1] = u32(pos)
	b.kids = b.kids[:base]
	b.recs[ro(self)+2] = u32(n)
	b.recs[ro(self)+3] = u32(len(b.recs) / recWords)
	return pos
}

func (b *builder) object(pos int) int {
	h := u32(len(b.kidx))
	self := b.push(kObject, h, 0)
	b.kidx = append(b.kidx, u32(pos), 0, 0)
	base := len(b.ents)
	pos = skipWS(b.src, pos+1)
	if b.src[pos] != '}' {
		for {
			keyRec := u32(len(b.recs) / recWords)
			pos = skipWS(b.src, b.str(pos))
			pos = skipWS(b.src, pos+1) // ':'
			pos = skipWS(b.src, b.value(pos))
			b.ents = append(b.ents, entry{key: keyBytes(b.src, b.recs, keyRec), rec: keyRec + 1})
			if b.src[pos] == '}' {
				break
			}
			pos = skipWS(b.src, pos+1) // ','
		}
	}
	uniq := dedupe(b.ents[base:])
	b.kidx[h+1] = u32(pos + 1)
	b.kidx[h+2] = u32(len(b.kidx))
	for _, e := range uniq {
		b.kidx = append(b.kidx, e.rec)
	}
	b.recs[ro(self)+2] = u32(len(uniq))
	b.recs[ro(self)+3] = u32(len(b.recs) / recWords)
	b.ents = b.ents[:base]
	return pos + 1
}

// dedupe sorts entries by key (stable) and keeps the last of each equal run,
// in place, matching the decoder's last-duplicate-wins. Shared by the builder
// and the validator so both agree on the canonical index.
func dedupe(es []entry) []entry {
	cmp := func(a, b entry) int { return bytes.Compare(a.key, b.key) }
	sorted := true
	for i := 1; i < len(es); i++ {
		if bytes.Compare(es[i-1].key, es[i].key) >= 0 {
			sorted = false
			break
		}
	}
	if sorted {
		return es
	}
	slices.SortStableFunc(es, cmp)
	out := es[:0]
	for i, e := range es {
		if i+1 < len(es) && bytes.Equal(e.key, es[i+1].key) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// keyBytes returns the decoded bytes of the string record at rec; it aliases
// the source unless the string needs unquoting.
func keyBytes(src []byte, recs []uint32, rec uint32) []byte {
	r := recs[ro(rec) : ro(rec)+recWords]
	raw := src[r[1] : r[1]+r[2]]
	if r[0]&flagDecode == 0 {
		return raw
	}
	return unquote(raw)
}

func getu4(s []byte) rune {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return -1
	}
	var r rune
	for _, c := range s[2:6] {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			c = c - 'A' + 10
		default:
			return -1
		}
		r = r*16 + rune(c)
	}
	return r
}

// unquote decodes the contents of a JSON string (without quotes) exactly as
// encoding/json does: invalid UTF-8 bytes and unpaired surrogates become U+FFFD.
// The input is known to be a valid JSON string body.
func unquote(s []byte) []byte {
	b := make([]byte, 0, len(s)+2*utf8.UTFMax)
	for r := 0; r < len(s); {
		switch c := s[r]; {
		case c == '\\':
			r++
			switch s[r] {
			case '"', '\\', '/':
				b = append(b, s[r])
				r++
			case 'b':
				b, r = append(b, '\b'), r+1
			case 'f':
				b, r = append(b, '\f'), r+1
			case 'n':
				b, r = append(b, '\n'), r+1
			case 'r':
				b, r = append(b, '\r'), r+1
			case 't':
				b, r = append(b, '\t'), r+1
			case 'u':
				r--
				rr := getu4(s[r:])
				r += 6
				if utf16.IsSurrogate(rr) {
					rr1 := getu4(s[r:])
					if dec := utf16.DecodeRune(rr, rr1); dec != unicode.ReplacementChar {
						r += 6
						b = utf8.AppendRune(b, dec)
						break
					}
					rr = unicode.ReplacementChar
				}
				b = utf8.AppendRune(b, rr)
			}
		case c < utf8.RuneSelf:
			b = append(b, c)
			r++
		default:
			rr, size := utf8.DecodeRune(s[r:])
			r += size
			b = utf8.AppendRune(b, rr)
		}
	}
	return b
}

// u32 narrows an offset or count. Build refuses sources over MaxSourceLen and
// every record, header and entry count is bounded by the source length, so the
// conversion cannot truncate.
func u32(n int) uint32 { return uint32(n) } //nolint:gosec // bounded by MaxSourceLen

// ro is the word offset of record i. The multiply happens in int so a tape
// near MaxSourceLen cannot wrap a uint32.
func ro(i uint32) int { return int(i) * recWords }

// fit returns s without unused capacity when more than a quarter is slack, so
// a sparse tape (one huge string) does not pin a source-sized allocation.
func fit(s []uint32) []uint32 {
	if cap(s) > len(s)+len(s)/4+64 {
		return slices.Clone(s)
	}
	return s
}
