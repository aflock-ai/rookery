// jade:ring local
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

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// The index is a cache over UnhashedOpens. Whatever the other writers do to the
// slice (append, filter in place, replace with a copy, append into shared spare
// capacity from a copied header, truncate), find answers what a forward scan
// answers, with and without a match predicate.
func TestUnhashedIndexFindMatchesAScan(t *testing.T) {
	reasons := []string{"file removed before hash", reasonPathReplaced + ": x", "process exited"}
	replaced := func(u *UnhashedOpen) bool { return strings.HasPrefix(u.Reason, reasonPathReplaced) }
	for seed := int64(1); seed <= 40; seed++ {
		r := rand.New(rand.NewSource(seed))
		var s []UnhashedOpen
		var x unhashedIndex
		path := func() string { return fmt.Sprintf("/w/p%d", r.Intn(30)) }
		for step := 0; step < 400; step++ {
			switch op := r.Intn(10); {
			case op < 6:
				s = append(s, UnhashedOpen{Path: path(), Reason: reasons[r.Intn(len(reasons))]})
			case op == 6: // the fanotify reconcile: filter in place
				kept := s[:0]
				for _, u := range s {
					if r.Intn(3) > 0 {
						kept = append(kept, u)
					}
				}
				s = kept
			case op == 7: // a replacement with a fresh backing array
				s = append([]UnhashedOpen(nil), s...)
			case op == 8: // another header appends into the shared spare capacity
				other := s[:len(s):cap(s)]
				_ = append(other, UnhashedOpen{Path: path()})
			default:
				if r.Intn(4) == 0 {
					s = s[:0]
				}
			}
			for k := 0; k < 3; k++ {
				p := path()
				if got, want := x.find(s, p, nil), scanUnhashed(s, p, nil); got != want {
					t.Fatalf("seed %d step %d: find(%s) = %d, scan = %d", seed, step, p, got, want)
				}
				if got, want := x.find(s, p, replaced), scanUnhashed(s, p, replaced); got != want {
					t.Fatalf("seed %d step %d: find(%s, replaced) = %d, scan = %d", seed, step, p, got, want)
				}
			}
		}
	}
}

// examined counts the entries find looks at, so a test can hold the dedup's
// work per event without timing it: the entries it indexes, the path's own
// entries it compares, and the slice up to the answer when it falls back to a
// scan.
func TestUnhashedIndexCountsWhatItExamines(t *testing.T) {
	s := []UnhashedOpen{{Path: "/a"}, {Path: "/b"}, {Path: "/c"}}
	var x unhashedIndex
	if got := x.find(s, "/c", nil); got != 2 {
		t.Fatalf("find(/c) = %d, want 2", got)
	}
	if want := len(s) + 1; x.examined != want {
		t.Fatalf("building the index and one lookup examined %d entries, want %d", x.examined, want)
	}
	if got := x.find(s, "/c", nil); got != 2 {
		t.Fatalf("find(/c) = %d, want 2", got)
	}
	if want := len(s) + 2; x.examined != want {
		t.Fatalf("a second indexed lookup brought examined to %d, want %d", x.examined, want)
	}
	s[2].Path = "/z" // rewritten in place: this lookup of /c falls back to a scan
	if got := x.find(s, "/c", nil); got != -1 {
		t.Fatalf("find(/c) after the rewrite = %d, want -1", got)
	}
	if want := len(s) + 3 + len(s); x.examined != want {
		t.Fatalf("the scan fallback brought examined to %d, want %d", x.examined, want)
	}
}
