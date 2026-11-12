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

package oci

import "strings"

// pathTree is a map from slash-separated paths to values that removes a
// whole subtree in time proportional to what it removes, not to everything
// it holds: a layer of N entries is processed in O(N), not O(N^2).
type pathTree[V any] struct {
	m    map[string]V
	kids map[string]map[string]struct{} // parent path -> child paths ever put below it
}

func newPathTree[V any]() *pathTree[V] {
	return &pathTree[V]{m: map[string]V{}, kids: map[string]map[string]struct{}{}}
}

// parentPath is the directory holding p; "" is the root and has no parent.
func parentPath(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

func (t *pathTree[V]) put(name string, v V) {
	t.m[name] = v
	for p := name; p != ""; {
		parent := parentPath(p)
		set := t.kids[parent]
		if set == nil {
			set = map[string]struct{}{}
			t.kids[parent] = set
		}
		if _, seen := set[p]; seen {
			return
		}
		set[p] = struct{}{}
		p = parent
	}
}

// del removes name alone.
func (t *pathTree[V]) del(name string) { delete(t.m, name) }

// delTree removes p and everything below it; with childrenOnly, only what is
// below it.
func (t *pathTree[V]) delTree(p string, childrenOnly bool) {
	t.clearBelow(p)
	if !childrenOnly {
		delete(t.m, p)
		if set := t.kids[parentPath(p)]; set != nil {
			delete(set, p)
		}
	}
}

func (t *pathTree[V]) clearBelow(p string) {
	for c := range t.kids[p] {
		t.clearBelow(c)
		delete(t.m, c)
	}
	delete(t.kids, p)
}
