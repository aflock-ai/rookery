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
	"encoding/json"
	"reflect"
)

// astShape counts what ast.InterfaceToValue builds for a Go value, node kind by
// node kind. The OPA AST allocates per node, so its size is linear in these
// counts (admission_test.go fits and pins the unit costs). The walk follows
// the Go value exactly as the conversion does, so a subtree shared between
// two views (input.steps.X and input.steps.X.collections) is visited, and
// counted, once per view: the conversion builds it once per view too.
type astShape struct {
	Objects  uint64 // maps and structs
	NonEmpty uint64 // objects with at least one entry (the first insert allocates the table)
	Keys     uint64 // entries across all objects
	Arrays   uint64
	Elems    uint64 // elements across all arrays
	Scalars  uint64 // strings, numbers, bools, nulls (leaf terms)
}

// maxShapeDepth bounds the walk. JSON this deep is not evidence; the engine
// itself would not survive it, so the caller refuses.
const maxShapeDepth = 512

// shapeOf walks v. ok is false when the walk cannot size the value (deeper
// than maxShapeDepth, which also catches a pointer cycle). A caller must treat
// that as "unknown, so too big", never as "small".
func shapeOf(v any) (s astShape, ok bool) {
	ok = s.walk(v, 0)
	return s, ok
}

func (s *astShape) walk(v any, depth int) bool {
	if depth > maxShapeDepth {
		return false
	}
	switch x := v.(type) {
	case nil, bool, string, json.Number, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		s.Scalars++
		return true
	case map[string]any:
		s.addObject(len(x))
		for _, e := range x {
			if !s.walk(e, depth+1) {
				return false
			}
		}
		return true
	case []any:
		s.Arrays++
		s.Elems += lenU64(len(x))
		for _, e := range x {
			if !s.walk(e, depth+1) {
				return false
			}
		}
		return true
	}
	return s.walkReflect(reflect.ValueOf(v), depth)
}

// walkReflect sizes the types the fast path does not name: typed structs,
// maps and slices, pointers. ast.InterfaceToValue round-trips these through
// JSON, which costs at least as much per node, so counting them like their
// generic equivalents under-counts, and the unit costs carry the margin.
func (s *astShape) walkReflect(rv reflect.Value, depth int) bool {
	if depth > maxShapeDepth {
		return false
	}
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			s.Scalars++
			return true
		}
		return s.walkReflect(rv.Elem(), depth+1)
	case reflect.Map:
		s.addObject(rv.Len())
		it := rv.MapRange()
		for it.Next() {
			if !s.walkReflect(it.Value(), depth+1) {
				return false
			}
		}
	case reflect.Struct:
		s.addObject(rv.NumField())
		for i := 0; i < rv.NumField(); i++ {
			if !s.walkReflect(rv.Field(i), depth+1) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		s.Arrays++
		s.Elems += lenU64(rv.Len())
		for i := 0; i < rv.Len(); i++ {
			if !s.walkReflect(rv.Index(i), depth+1) {
				return false
			}
		}
	default: // Invalid and every scalar kind
		s.Scalars++
	}
	return true
}

// addObject counts one object with n entries.
func (s *astShape) addObject(n int) {
	s.Objects++
	if n > 0 {
		s.NonEmpty++
	}
	s.Keys += lenU64(n)
}

// lenU64 is a length as a uint64; a length is never negative.
func lenU64(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n) //nolint:gosec // checked non-negative
}
