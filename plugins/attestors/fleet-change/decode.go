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

package fleetchange

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// maxDepth bounds open containers, the record's own object included. The
// predicate nests four deep (steps[].output); detail is the only field of
// open shape and the producer's detail is flat.
const maxDepth = 32

// Decode reads one record with a single strict reader of the bytes. The
// record was written by the producer's json.Marshal of the Predicate, and
// the decoder takes nothing that marshal does not write: the predicate's
// own object and no other value at the top; a key that is a field's json
// name byte for byte, once, with no unknown, escaped or cased spelling; a
// value of the field's own kind, an int from an integer literal only (no
// fraction, exponent or -0), a time in its own spelling; no null anywhere,
// since an empty optional field is omitted; valid UTF-8 with no byte order
// mark and no lone surrogate escape; at most maxDepth open containers; and
// nothing after the record but whitespace. A required field never set is
// refused when its object closes. The caps are then checked on the built
// value by Validate.
//
// Four review rounds on the attestor went to the one defect this replaces:
// encoding/json's struct decoder beside a hand-written presence check, two
// readers of the same bytes that disagreed on absent fields, cased and
// repeated keys, and where the record ends. encoding/json is not on the
// read path at all. cilock is built by two toolchains (the tree pins 1.27,
// the package build 1.26) whose encoding/json differ: 1.27's reads an
// escape inside a time literal, 1.26's hands time.UnmarshalJSON the raw
// literal and fails on it. A decoder built on either would answer
// differently on the two.
func Decode(b []byte) (Predicate, error) {
	var p Predicate
	if len(b) > MaxRecordBytes {
		return p, fmt.Errorf("record is %d bytes, over the %d cap", len(b), MaxRecordBytes)
	}
	if !utf8.Valid(b) {
		return p, errors.New("record is not valid UTF-8")
	}
	d := &decoder{b: b}
	if err := d.value(reflect.ValueOf(&p).Elem(), "record", 0); err != nil {
		return p, err
	}
	if d.skipSpace(); d.pos != len(b) {
		return p, errors.New("trailing data after the record")
	}
	return p, Validate(p)
}

// decoder builds a value from the bytes by walking its Go type: the type
// says what each position admits, and the scanner below reads only that.
type decoder struct {
	b   []byte
	pos int
}

var (
	rawMessageType = reflect.TypeFor[json.RawMessage]()
	timeType       = reflect.TypeFor[time.Time]()
)

func (d *decoder) value(v reflect.Value, at string, depth int) error {
	switch t := v.Type(); {
	case t == rawMessageType:
		d.skipSpace()
		start := d.pos
		if err := d.skipAny(at, depth, false); err != nil {
			return err
		}
		v.SetBytes(append([]byte(nil), d.b[start:d.pos]...))
		return nil
	case t == timeType:
		return d.timeValue(v, at)
	case t.Kind() == reflect.Pointer:
		v.Set(reflect.New(t.Elem()))
		return d.value(v.Elem(), at, depth)
	case t.Kind() == reflect.Struct:
		return d.object(v, at, depth)
	case t.Kind() == reflect.Slice:
		return d.array(v, at, depth)
	}
	return d.scalar(v, at)
}

// timeValue takes a time as time.Time marshals it, with nothing to escape;
// an escape inside the literal is not its spelling.
func (d *decoder) timeValue(v reflect.Value, at string) error {
	raw, err := d.str(at)
	if err != nil {
		return err
	}
	if bytes.IndexByte(raw, '\\') >= 0 {
		return fmt.Errorf("%s: time %s is not written in its own spelling", at, raw)
	}
	var tm time.Time
	if err := tm.UnmarshalText(raw[1 : len(raw)-1]); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	v.Set(reflect.ValueOf(tm))
	return nil
}

// scalar takes the one literal kind a string, bool or int field admits.
func (d *decoder) scalar(v reflect.Value, at string) error {
	switch v.Kind() {
	case reflect.String:
		raw, err := d.str(at)
		if err != nil {
			return err
		}
		s, err := unquote(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		v.SetString(s)
	case reflect.Bool:
		switch {
		case d.literal("true"):
			v.SetBool(true)
		case d.literal("false"):
			v.SetBool(false)
		default:
			return d.mismatch(at, "a boolean")
		}
	case reflect.Int:
		n, err := d.integer(at)
		if err != nil {
			return err
		}
		v.SetInt(n)
	default:
		return fmt.Errorf("%s: the predicate's %s field has no decoder", at, v.Type())
	}
	return nil
}

// integer takes an integer literal: the JSON number grammar admits a
// fraction and an exponent, and strconv takes "-0" as 0, but the producer
// writes an int as strconv formats it and none of those are that.
func (d *decoder) integer(at string) (int64, error) {
	raw, err := d.number()
	if err != nil {
		return 0, d.mismatch(at, "an integer")
	}
	s := string(raw)
	if bytes.ContainsAny(raw, ".eE") || s == "-0" {
		return 0, fmt.Errorf("%s: %s is not an integer literal", at, s)
	}
	n, err := strconv.ParseInt(s, 10, strconv.IntSize)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", at, err)
	}
	return n, nil
}

// object fills a struct from the members of one JSON object. A key is the
// field's json name byte for byte in the input, and a field without
// omitempty that no member set is refused when the object closes.
func (d *decoder) object(v reflect.Value, at string, depth int) error {
	if depth++; depth > maxDepth {
		return fmt.Errorf("%s: nested deeper than %d", at, maxDepth)
	}
	if !d.delim('{') {
		return d.mismatch(at, "an object")
	}
	fields := fieldsOf(v.Type())
	seen := make([]bool, len(fields))
	for first := true; !d.delim('}'); first = false {
		if !first && !d.delim(',') {
			return d.mismatch(at, "a comma or the end of the object")
		}
		key, err := d.str(at)
		if err != nil {
			return err
		}
		i := indexOf(fields, key)
		if i < 0 {
			return fmt.Errorf("%s: unknown field %s (a key is a field's json name in its own spelling)", at, key)
		}
		if seen[i] {
			return fmt.Errorf("%s: key %s appears twice", at, key)
		}
		seen[i] = true
		if !d.delim(':') {
			return d.mismatch(join(at, fields[i].name), "a colon")
		}
		if err := d.value(v.Field(fields[i].index), join(at, fields[i].name), depth); err != nil {
			return err
		}
	}
	for i, f := range fields {
		if !seen[i] && !f.omitempty {
			return fmt.Errorf("%s is absent: the producer writes every field, so a record without one is not its record", join(at, f.name))
		}
	}
	return nil
}

// array fills a slice from the elements of one JSON array.
func (d *decoder) array(v reflect.Value, at string, depth int) error {
	if depth++; depth > maxDepth {
		return fmt.Errorf("%s: nested deeper than %d", at, maxDepth)
	}
	if !d.delim('[') {
		return d.mismatch(at, "an array")
	}
	out := reflect.MakeSlice(v.Type(), 0, 0)
	for i := 0; !d.delim(']'); i++ {
		if i > 0 && !d.delim(',') {
			return d.mismatch(at, "a comma or the end of the array")
		}
		elem := reflect.New(v.Type().Elem()).Elem()
		if err := d.value(elem, fmt.Sprintf("%s[%d]", at, i), depth); err != nil {
			return err
		}
		out = reflect.Append(out, elem)
	}
	v.Set(out)
	return nil
}

// skipAny reads past one JSON value of any shape, for a json.RawMessage
// field, holding it to the grammar and the depth bound. null is refused at
// the field, as everywhere; inside the value it is content.
func (d *decoder) skipAny(at string, depth int, nullOK bool) error {
	switch d.skipSpace(); d.peek() {
	case '{', '[':
		return d.skipContainer(at, depth)
	case '"':
		_, err := d.str(at)
		return err
	case 't', 'f', 'n':
		if d.literal("true") || d.literal("false") || (nullOK && d.literal("null")) {
			return nil
		}
		return d.mismatch(at, "a value")
	default:
		if _, err := d.number(); err != nil {
			return d.mismatch(at, "a value")
		}
		return nil
	}
}

// skipContainer reads past the object or array that opens at the position.
func (d *decoder) skipContainer(at string, depth int) error {
	if depth++; depth > maxDepth {
		return fmt.Errorf("%s: nested deeper than %d", at, maxDepth)
	}
	closing, member := byte('}'), true
	if d.b[d.pos] == '[' {
		closing, member = ']', false
	}
	d.pos++
	for first := true; !d.delim(closing); first = false {
		if !first && !d.delim(',') {
			return d.mismatch(at, "a comma or a closing delimiter")
		}
		if member {
			if _, err := d.str(at); err != nil {
				return err
			}
			if !d.delim(':') {
				return d.mismatch(at, "a colon")
			}
		}
		if err := d.skipAny(at, depth, true); err != nil {
			return err
		}
	}
	return nil
}

// mismatch names what was found where want was expected; a null is named
// as the absence it is.
func (d *decoder) mismatch(at, want string) error {
	d.skipSpace()
	switch {
	case d.pos >= len(d.b):
		return fmt.Errorf("%s: the record ends where %s should be", at, want)
	case bytes.HasPrefix(d.b[d.pos:], []byte("null")):
		return fmt.Errorf("%s is absent (null): the producer writes every field and never null", at)
	}
	return fmt.Errorf("%s: %q at byte %d is not %s", at, d.b[d.pos], d.pos, want)
}

// The scanner: each reader takes one token at the position after any JSON
// whitespace, or takes nothing and reports so.

func (d *decoder) skipSpace() {
	for d.pos < len(d.b) && (d.b[d.pos] == ' ' || d.b[d.pos] == '\t' || d.b[d.pos] == '\n' || d.b[d.pos] == '\r') {
		d.pos++
	}
}

func (d *decoder) peek() byte {
	if d.pos < len(d.b) {
		return d.b[d.pos]
	}
	return 0
}

func (d *decoder) delim(c byte) bool {
	if d.skipSpace(); d.peek() == c {
		d.pos++
		return true
	}
	return false
}

func (d *decoder) literal(lit string) bool {
	if d.skipSpace(); bytes.HasPrefix(d.b[d.pos:], []byte(lit)) {
		d.pos += len(lit)
		return true
	}
	return false
}

// numberLiteral is the JSON number grammar (RFC 8259 section 6).
var numberLiteral = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`)

// number takes one number literal and returns it as written.
func (d *decoder) number() ([]byte, error) {
	d.skipSpace()
	loc := numberLiteral.FindIndex(d.b[d.pos:])
	if loc == nil {
		return nil, errors.New("not a number")
	}
	start := d.pos
	d.pos += loc[1]
	return d.b[start:d.pos], nil
}

// str takes one JSON string and returns it as written, quotes included:
// no control character, and only the escapes the grammar names.
func (d *decoder) str(at string) ([]byte, error) {
	if d.skipSpace(); d.peek() != '"' {
		return nil, d.mismatch(at, "a string")
	}
	start := d.pos
	for i := d.pos + 1; i < len(d.b); i++ {
		switch c := d.b[i]; {
		case c == '"':
			d.pos = i + 1
			return d.b[start:d.pos], nil
		case c < 0x20:
			return nil, fmt.Errorf("%s: control byte %q in a string", at, c)
		case c == '\\':
			if i++; i >= len(d.b) {
				break
			}
			switch d.b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if i+4 >= len(d.b) || !isHex(string(d.b[i+1:i+5]), 4) {
					return nil, fmt.Errorf("%s: bad \\u escape in a string", at)
				}
				i += 4
			default:
				return nil, fmt.Errorf("%s: bad escape \\%c in a string", at, d.b[i])
			}
		}
	}
	return nil, fmt.Errorf("%s: unterminated string", at)
}

// unquote decodes a string str returned. A \u escape of a surrogate must be
// one of a pair; encoding/json reads a lone one as U+FFFD, which signs a
// text the file does not hold.
func unquote(raw []byte) (string, error) {
	raw = raw[1 : len(raw)-1]
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw), nil
	}
	var sb strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			sb.WriteByte(raw[i])
			continue
		}
		i++
		switch raw[i] {
		case 'u':
			r := hex4(raw[i+1:])
			i += 4
			if r >= 0xD800 && r <= 0xDFFF {
				if r >= 0xDC00 || i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
					return "", errors.New("lone surrogate escape in a string")
				}
				lo := hex4(raw[i+3:])
				if lo < 0xDC00 || lo > 0xDFFF {
					return "", errors.New("lone surrogate escape in a string")
				}
				r, i = (r-0xD800)<<10+(lo-0xDC00)+0x10000, i+6
			}
			sb.WriteRune(r)
		case '"', '\\', '/':
			sb.WriteByte(raw[i])
		default: // b f n r t, as str admitted
			sb.WriteByte("\b\f\n\r\t"[strings.IndexByte("bfnrt", raw[i])])
		}
	}
	return sb.String(), nil
}

// hex4 is the code point of the four hex digits str admitted after \u.
func hex4(b []byte) rune {
	var r rune
	for _, c := range b[:4] {
		switch r <<= 4; {
		case c >= 'a':
			r |= rune(c-'a') + 10
		case c >= 'A':
			r |= rune(c-'A') + 10
		default:
			r |= rune(c - '0')
		}
	}
	return r
}

type field struct {
	name      string
	quoted    []byte
	index     int
	omitempty bool
}

// fieldsOf is a struct's decodable fields in order: those with a json name.
func fieldsOf(t reflect.Type) []field {
	fields := make([]field, 0, t.NumField())
	for i := range t.NumField() {
		name, opts, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		fields = append(fields, field{name: name, quoted: []byte(`"` + name + `"`), index: i, omitempty: strings.Contains(opts, "omitempty")})
	}
	return fields
}

// indexOf is the field whose quoted name is key, byte for byte.
func indexOf(fields []field, key []byte) int {
	for i, f := range fields {
		if bytes.Equal(f.quoted, key) {
			return i
		}
	}
	return -1
}

func join(at, key string) string {
	if at == "record" {
		return key
	}
	return at + "." + key
}
