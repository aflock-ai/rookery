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

package classmap

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
)

// Tuple is the identity of a map entry: one (pattern, class) pair. Digests
// cover pairs, so how classes are grouped into entries does not change them.
type Tuple struct {
	Pattern string `json:"pattern"`
	Class   string `json:"class"`
}

// Tuples expands the map to its (pattern, class) pairs, sorted in canonical
// order with duplicates dropped. An entry with no classes contributes nothing.
func (m ClassMap) Tuples() []Tuple {
	var out []Tuple
	for _, e := range m.Entries {
		for _, c := range e.Classes {
			out = append(out, Tuple{Pattern: e.Pattern, Class: c})
		}
	}
	return canonicalOrder(out)
}

// TupleDigest is the digest of a (pattern, class) tuple set. Canonical
// encoding, version 1 (the vectors in testdata/vectors.json pin it):
//
//	tuples    = sort by class, then by pattern, comparing raw UTF-8 bytes;
//	            drop exact duplicates
//	netstring = decimal(byte length) ":" bytes ","
//	canonical = "classmap.tuples.v1\n"
//	            then, per tuple in order, netstring(class) netstring(pattern)
//	digest    = "sha256:" + lowercase hex of sha256(canonical)
//
// Patterns are hashed as stored: no case folding, no trimming. The length
// prefix makes the framing unambiguous for any bytes, newlines included. An
// empty set hashes the header alone. The order of the input and duplicates do
// not matter.
func TupleDigest(tuples []Tuple) string {
	sum := sha256.Sum256(canonicalTuples(tuples))
	return "sha256:" + hex.EncodeToString(sum[:])
}

const tupleHeader = "classmap.tuples.v1\n"

func canonicalTuples(tuples []Tuple) []byte {
	b := []byte(tupleHeader)
	for _, t := range canonicalOrder(append([]Tuple(nil), tuples...)) {
		b = appendNetstring(b, t.Class)
		b = appendNetstring(b, t.Pattern)
	}
	return b
}

func appendNetstring(b []byte, s string) []byte {
	b = strconv.AppendInt(b, int64(len(s)), 10)
	b = append(b, ':')
	b = append(b, s...)
	return append(b, ',')
}

func canonicalOrder(t []Tuple) []Tuple {
	sort.Slice(t, func(i, j int) bool {
		if t[i].Class != t[j].Class {
			return t[i].Class < t[j].Class
		}
		return t[i].Pattern < t[j].Pattern
	})
	out := t[:0]
	for _, x := range t {
		if len(out) == 0 || x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}
