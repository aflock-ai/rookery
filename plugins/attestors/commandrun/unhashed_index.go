// Copyright 2026 The Rookery Contributors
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

package commandrun

// unhashedIndex answers "which UnhashedOpens entry of this record has this
// path" without scanning the record's entries. The eBPF record path asks it on
// every open that did not hash; a scan there made one process's cost grow with
// the number of distinct unhashed paths it had, not with its opens: 1M opens
// over 80k files spent 73% of the dispatcher's CPU comparing paths (perffz P3,
// 2026-11-07).
//
// It is a cache over the slice and never the record of truth. It holds, for
// the first n entries of the backing array that starts at base, each path's
// entry indices in order. While the trace runs, the other writers of a
// record's UnhashedOpens (the ptrace userspace-filesystem path) only append; an
// append is picked up as entries past n, and a replacement or truncation
// changes base or makes the slice shorter than n, which drops the cache. The
// writers that filter in place (the fanotify reconcile, the multi-file checks)
// work on procInfoArray's copies after the trace has ended, when no lookup
// follows. No writer rewrites an entry's Path in place; an index entry whose
// Path no longer matches drops the cache and the call answers by a scan.
type unhashedIndex struct {
	at   map[string][]int
	n    int
	base *UnhashedOpen
	// examined counts the entries find has looked at (indexed, compared or
	// scanned) over the index's life, cache drops included. Tests read it to
	// hold the dedup's work per event without timing it.
	examined int
}

// find returns the index of the first entry of s with Path == path for which
// match (nil: any) is true, or -1. It is what a forward scan of s returns.
func (x *unhashedIndex) find(s []UnhashedOpen, path string, match func(*UnhashedOpen) bool) int {
	if len(s) == 0 {
		*x = unhashedIndex{examined: x.examined}
		return -1
	}
	if x.at == nil || x.base != &s[0] || x.n > len(s) {
		*x = unhashedIndex{at: make(map[string][]int, len(s)), base: &s[0], examined: x.examined}
	}
	for i := x.n; i < len(s); i++ {
		x.at[s[i].Path] = append(x.at[s[i].Path], i)
	}
	x.examined += len(s) - x.n
	x.n = len(s)
	for _, i := range x.at[path] {
		x.examined++
		if s[i].Path != path {
			// Rewritten in place, against the invariant above: answer by a
			// scan this time and rebuild on the next call.
			*x = unhashedIndex{examined: x.examined}
			found := scanUnhashed(s, path, match)
			if found < 0 {
				x.examined += len(s)
			} else {
				x.examined += found + 1
			}
			return found
		}
		if match == nil || match(&s[i]) {
			return i
		}
	}
	return -1
}

func scanUnhashed(s []UnhashedOpen, path string, match func(*UnhashedOpen) bool) int {
	for i := range s {
		if s[i].Path == path && (match == nil || match(&s[i])) {
			return i
		}
	}
	return -1
}
