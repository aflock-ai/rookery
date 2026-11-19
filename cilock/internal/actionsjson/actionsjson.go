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

// Package actionsjson keeps JSON that cilock writes to stdout from carrying
// a GitHub Actions workflow command (testifysec/judge#21406).
//
// The runner reads stdout as well as stderr for workflow commands. JSON
// already escapes newlines and control characters, so a `::` command cannot
// start a line inside an encoded value. The legacy `##[` marker is different:
// the runner honours it anywhere in a line, and a policy's rego deny message
// or a refusal reason that contains it reaches the JSON verbatim.
//
// The fix rewrites `##[` as `##\u005b`. That is safe and loses nothing:
//
//   - `#` is not a JSON token, so `##[` can only occur inside a string.
//   - Inside a string, `#` is never part of an escape sequence (escapes are
//     `\` followed by one of `"\/bfnrtu`, then hex digits for `\u`), so the
//     `[` after `##` is always a literal `[`, and `\u005b` is the standard
//     escape for it. Decoding yields byte-identical values.
//   - Output with no `##[` is written unchanged.
package actionsjson

import (
	"bytes"
	"io"
)

const escapedBracket = `\u005b`

// Escape returns b with every `##[` rewritten as `##\u005b`. b must be
// encoded JSON. When b has no `##[`, Escape returns b itself.
func Escape(b []byte) []byte {
	if !bytes.Contains(b, []byte("##[")) {
		return b
	}
	return bytes.ReplaceAll(b, []byte("##["), []byte("##"+escapedBracket))
}

// Writer applies Escape to a stream of encoded JSON, including a marker
// that a caller's Write calls split, as in `##` then `[`.
type Writer struct {
	w io.Writer
	// hashes counts the trailing `#` bytes already written, up to 2.
	hashes int
	// pending is the rest of an escape a short write cut off. Its `[` was
	// counted as written, so the next Write sends pending first.
	pending []byte
}

// NewWriter wraps w. Every byte written must be part of encoded JSON.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// step advances the `#` count past c and reports whether c is a marker's
// `[`, which is written as escapedBracket.
func step(hashes int, c byte) (int, bool) {
	switch {
	case c == '#':
		return min(hashes+1, 2), false
	case c == '[' && hashes == 2:
		return 0, true
	default:
		return 0, false
	}
}

// Write writes p to the underlying writer with every `##[` escaped, in one
// call to it once any pending escape is sent. The count it returns is of
// p's bytes, not the escaped bytes, so the destination always holds a
// prefix of the escaped stream and a caller that retries p[n:] continues
// it exactly: on a short write the count stops at the first byte none of
// whose escaped form landed, and an escape cut partway counts its `[` as
// written and keeps the rest pending.
func (x *Writer) Write(p []byte) (int, error) {
	if err := x.flushPending(); err != nil {
		return 0, err
	}
	out, hashes := x.escape(p)
	n, err := x.w.Write(out)
	if err == nil && n == len(out) {
		x.hashes = hashes
		return len(p), nil
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	return x.consumed(p, n), err
}

func (x *Writer) flushPending() error {
	if len(x.pending) == 0 {
		return nil
	}
	n, err := x.w.Write(x.pending)
	x.pending = x.pending[n:]
	if err == nil && len(x.pending) > 0 {
		err = io.ErrShortWrite
	}
	if err == nil {
		x.pending = nil
	}
	return err
}

// escape returns p escaped from the current marker state, and the state
// after it. It returns p itself when nothing needs escaping.
func (x *Writer) escape(p []byte) ([]byte, int) {
	var out []byte // nil until the first replacement
	start, hashes := 0, x.hashes
	for i, c := range p {
		var esc bool
		if hashes, esc = step(hashes, c); esc {
			out = append(out, p[start:i]...)
			out = append(out, escapedBracket...)
			start = i + 1
		}
	}
	if out == nil {
		return p, hashes
	}
	return append(out, p[start:]...), hashes
}

// consumed advances the marker state over the bytes of p whose escaped form
// reached the first n bytes written, and returns how many there are.
func (x *Writer) consumed(p []byte, n int) int {
	written := 0
	for i, c := range p {
		next, esc := step(x.hashes, c)
		size := 1
		if esc {
			size = len(escapedBracket)
		}
		if written+size > n {
			if written == n {
				return i
			}
			x.pending = []byte(escapedBracket)[n-written:]
			x.hashes = next
			return i + 1
		}
		written += size
		x.hashes = next
	}
	return len(p)
}
