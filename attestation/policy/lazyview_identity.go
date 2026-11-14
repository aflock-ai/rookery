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

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"hash"
	"sort"
)

// lazyContextSum hashes a step context that holds lazyBody placeholders
// WITHOUT forcing them. The gate memo (gate_memo.go forStep) hashes the whole
// context with json.Marshal, and a marshal calls every placeholder's
// MarshalJSON: it would hydrate and encode the 89 MB trace for a key. A
// placeholder is hashed by its id instead (lazyCell.id), which names its
// content: the digest of its bytes, or the signed skeleton it is derived from
// plus the member name. The walk is injective over the value shapes a context
// holds (every item carries a type tag and a length), so two contexts hash
// equal only when they are equal as values, as the json.Marshal key was.
//
// ok is false when the context holds no placeholder (the caller keeps its
// existing hash, so nothing changes for eager contexts) or holds a value the
// walk does not know. An unknown value means "unkeyable": the memo then
// evaluates fresh, it never guesses (gate_memo.go forStep).
func lazyContextSum(ctx map[string]interface{}) (sum []byte, ok bool) {
	h := sha256.New()
	w := &identityWalk{h: h}
	w.value(ctx)
	if w.unknown || !w.sawLazy {
		return nil, false
	}
	return h.Sum(nil), true
}

type identityWalk struct {
	h       hash.Hash
	sawLazy bool
	unknown bool
}

func (w *identityWalk) framed(tag byte, s string) {
	var n [9]byte
	n[0] = tag
	binary.BigEndian.PutUint64(n[1:], uint64(len(s))) //nolint:gosec // a length
	w.h.Write(n[:])
	_, _ = w.h.Write([]byte(s))
}

func (w *identityWalk) count(tag byte, n int) {
	var b [9]byte
	b[0] = tag
	binary.BigEndian.PutUint64(b[1:], uint64(n)) //nolint:gosec // a count
	w.h.Write(b[:])
}

func (w *identityWalk) value(v interface{}) {
	if w.unknown {
		return
	}
	switch x := v.(type) {
	case nil:
		w.count('z', 0)
	case bool:
		if x {
			w.count('t', 1)
		} else {
			w.count('t', 0)
		}
	case string:
		w.framed('s', x)
	case json.Number:
		// The exact literal, as the marshal wrote it.
		w.framed('n', string(x))
	case lazyBody:
		w.sawLazy = true
		w.framed('L', x.cell.id)
	case map[string]interface{}:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		w.count('m', len(keys))
		for _, k := range keys {
			w.framed('k', k)
			w.value(x[k])
		}
	case []interface{}:
		w.count('a', len(x))
		for _, e := range x {
			w.value(e)
		}
	default:
		w.unknown = true
	}
}
