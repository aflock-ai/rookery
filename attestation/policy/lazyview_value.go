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

package policy

// Page-fault input (docs/design/planned/verifier-memory-architecture.md, 2a).
//
// An attestor body is the typed marshal of a registered attestor (the bytes
// today's collectionContext decodes into one generic tree and then into AST
// terms twice). Here the body is split once at its top level. Small members are
// decoded exactly as today; a member over lazyViewThreshold stays a
// lazyBody, a value-type placeholder whose MarshalJSON hands OPA the member's
// bytes the first time the policy touches it. OPA's ast.LazyObject converts a
// child on Get through util.RoundTrip (json.Marshal then a UseNumber decode),
// which is the same decode today's context build applies, so a forced member is
// the value the eager tree held (invariant I4).
//
// What stock OPA allows (OPA-DEEP-DIVE.md 1.2), and what this file therefore
// guarantees to its callers:
//   - a placeholder is a VALUE type with a value-receiver MarshalJSON; a pointer
//     receiver is dereferenced away by util.Reference and marshals as {};
//   - laziness survives only down a pure map[string]interface{} chain;
//   - a failed fault panics inside OPA (term.go MustInterfaceToValue), so every
//     evaluation over a lazy input runs under lazyGuard (lazyview_guard.go).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
)

// lazyViewThreshold is the size above which a top-level member of an attestor
// body is left as a placeholder. It is a performance knob only: any value
// yields the same policy-visible input. A variable so tests can make every
// member lazy; nothing in production writes it.
var lazyViewThreshold = 4 << 10

// lazyCell is one deferred top-level member. produce runs at most once
// successfully; its bytes are kept for later faults of the same member (the
// legacy and the collections view fault the same cell). Cells are shared by
// every evaluation over one step context and are safe for concurrent use,
// unlike the ast.LazyObject wrapper built per evaluation.
type lazyCell struct {
	mu      sync.Mutex
	done    bool
	b       []byte
	err     error
	produce func() ([]byte, error)
	faults  *atomic.Int64
	// id names the member's content without forcing it: equal ids mean equal
	// bytes. The gate memo hashes it in place of the member (lazyview_identity.go).
	id string
}

func (c *lazyCell) bytes() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.b, c.err
	}
	if c.faults != nil {
		c.faults.Add(1)
	}
	lazyFaulted.Add(1)
	b, err := c.produce()
	c.done, c.b, c.err = true, b, err
	if err == nil {
		c.produce = nil
	}
	return b, err
}

// lazyBody is the placeholder. It MUST stay a value type: see the file comment.
type lazyBody struct{ cell *lazyCell }

// MarshalJSON is the page fault. An error is returned, never swallowed: OPA
// turns it into a panic that lazyGuard maps to an evaluation error, which can
// never admit (invariant I2).
func (l lazyBody) MarshalJSON() ([]byte, error) {
	b, err := l.cell.bytes()
	if err != nil {
		return nil, fmt.Errorf("page fault: %w", err)
	}
	return b, nil
}

// newLazyBody returns a placeholder over raw bytes. faults, when non-nil,
// counts the cell's first fault (tests and bench output).
func newLazyBody(raw []byte, faults *atomic.Int64) lazyBody {
	lazyCreated.Add(1)
	sum := sha256.Sum256(raw)
	return lazyBody{cell: &lazyCell{produce: func() ([]byte, error) { return raw, nil }, faults: faults, id: "raw:" + hex.EncodeToString(sum[:])}}
}

// newDeferredBody is newLazyBody for a member that has to be computed on touch
// (hydration deferred into the placeholder). id must name every input of
// produce: two deferred bodies with one id must produce the same bytes.
func newDeferredBody(id string, produce func() ([]byte, error), faults *atomic.Int64) lazyBody {
	lazyCreated.Add(1)
	return lazyBody{cell: &lazyCell{produce: produce, faults: faults, id: "def:" + id}}
}

// decodeJSONValue is the decode today's collectionContext applies to a marshaled
// attestor: a Decoder with UseNumber.
func decodeJSONValue(b []byte) (interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// lazyMember is one top-level member of a JSON object: the decoded key and the
// member's value bytes, a capacity-clamped sub-slice of the source (no copy).
type lazyMember struct {
	key string
	raw []byte
}

// splitObject splits the top level of one JSON value. ok is false when the
// value is not an object (arrays, scalars and null stay on the eager path: a
// null body decodes to nil, not to {}). src must be valid JSON, which
// json.Marshal guarantees for everything collectionContext marshals; on
// anything the scanner does not understand it reports ok=false rather than
// guess. A duplicate key keeps the last member, as decoding into a map does.
func splitObject(src []byte) (members []lazyMember, ok bool) {
	i := skipSpace(src, 0)
	if i >= len(src) || src[i] != '{' {
		return nil, false
	}
	i = skipSpace(src, i+1)
	if i < len(src) && src[i] == '}' {
		return nil, skipSpace(src, i+1) == len(src)
	}
	index := map[string]int{}
	for {
		m, next, good := readMember(src, i)
		if !good {
			return nil, false
		}
		if at, dup := index[m.key]; dup {
			members[at] = m
		} else {
			index[m.key] = len(members)
			members = append(members, m)
		}
		i = skipSpace(src, next)
		if i >= len(src) {
			return nil, false
		}
		switch src[i] {
		case ',':
			i = skipSpace(src, i+1)
		case '}':
			return members, skipSpace(src, i+1) == len(src)
		default:
			return nil, false
		}
	}
}

// readMember reads `"key" : value` starting at src[i] and returns the member
// and the index just past its value.
func readMember(src []byte, i int) (lazyMember, int, bool) {
	if i >= len(src) || src[i] != '"' {
		return lazyMember{}, 0, false
	}
	end, good := scanString(src, i)
	if !good {
		return lazyMember{}, 0, false
	}
	var key string
	if err := json.Unmarshal(src[i:end], &key); err != nil {
		return lazyMember{}, 0, false
	}
	i = skipSpace(src, end)
	if i >= len(src) || src[i] != ':' {
		return lazyMember{}, 0, false
	}
	i = skipSpace(src, i+1)
	vend, good := scanValue(src, i)
	if !good {
		return lazyMember{}, 0, false
	}
	// Capacity-clamped: src is the shared kept view of a trace, and an append on
	// a member must reallocate, not write the bytes after it.
	return lazyMember{key: key, raw: src[i:vend:vend]}, vend, true
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && isSpace(b[i]) {
		i++
	}
	return i
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// scanString returns the index just past the string that starts at b[i].
func scanString(b []byte, i int) (int, bool) {
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return j + 1, true
		}
	}
	return 0, false
}

// scanValue returns the index just past the value that starts at b[i].
func scanValue(b []byte, i int) (int, bool) {
	if i >= len(b) {
		return 0, false
	}
	switch b[i] {
	case '"':
		return scanString(b, i)
	case '{', '[':
		return scanContainer(b, i)
	default:
		j := i
		for j < len(b) && b[j] != ',' && b[j] != '}' && b[j] != ']' && !isSpace(b[j]) {
			j++
		}
		return j, j > i
	}
}

// scanContainer returns the index just past the object or array at b[i].
func scanContainer(b []byte, i int) (int, bool) {
	depth := 0
	for j := i; j < len(b); j++ {
		switch b[j] {
		case '"':
			end, ok := scanString(b, j)
			if !ok {
				return 0, false
			}
			j = end - 1
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return j + 1, true
			}
		}
	}
	return 0, false
}

// lazyBodyValue turns one marshaled attestor body into the native value the
// context holds for it: a map whose big members are placeholders when the body
// is a large object, otherwise exactly the eager decode. The result is
// read-only and may be shared by evaluations.
func lazyBodyValue(b []byte, faults *atomic.Int64) (interface{}, error) {
	if len(b) > lazyViewThreshold {
		if out, ok := lazyObjectValue(b, faults); ok {
			return out, nil
		}
	}
	return decodeJSONValue(b)
}

// lazyObjectValue is the split of lazyBodyValue. ok is false when b is not an
// object or a small member does not decode; the caller then decodes b whole.
func lazyObjectValue(b []byte, faults *atomic.Int64) (map[string]interface{}, bool) {
	members, ok := splitObject(b)
	if !ok {
		return nil, false
	}
	out := make(map[string]interface{}, len(members))
	for _, m := range members {
		if len(m.raw) > lazyViewThreshold {
			out[m.key] = newLazyBody(m.raw, faults)
			continue
		}
		v, err := decodeJSONValue(m.raw)
		if err != nil {
			return nil, false
		}
		out[m.key] = v
	}
	return out, true
}
