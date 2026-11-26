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

package code_review

import (
	"errors"
	"sort"
	"time"
)

// Round is one signed review of a change as the prior rule reads it: what the
// review said (head, findingsDigest, the priors it carried, severity) and
// where it sits in the change's history (its signed time and statement
// digest).
type Round struct {
	Head           string
	FindingsDigest string
	Priors         []Prior
	Severity       string
	// Verdict and Scope: only a completed full review (APPROVED or
	// CHANGES_REQUESTED, scope full) stands; an incomplete one never consumes
	// the priors it carried.
	Verdict string
	Scope   string
	// Partial: the review left files out of its diff (a non-empty excluded
	// list). It reviewed part of the change, so it never stands, and the
	// priors it carried stay owed by the next review.
	Partial         bool
	At              time.Time
	StatementDigest string
}

func (r Round) id() Prior { return Prior{Head: r.Head, FindingsDigest: r.FindingsDigest} }

// before orders rounds by (signed time, statement digest).
func (r Round) before(o Round) bool {
	if !r.At.Equal(o.At) {
		return r.At.Before(o.At)
	}
	return r.StatementDigest < o.StatementDigest
}

// RequiredPriors is the set of priors self must carry (judge
// docs/design/planned/review-severity-stability.md, decisions 8 and 10): every
// standing round before self that no standing round before self carries, the
// leaves of the change's history. Sibling reviews that raced from one
// predecessor are all leaves, so the next review carries their union and a
// critical from either holds (Cole, 2026-11-26). A round stands when it is a
// completed full review of the whole diff (not Partial) and is not below critical on a head an earlier round
// found critical: that round was refused, and counting it would let it stand
// in for the critical. A round is carried only by a later standing round. Sorted by
// (head, findingsDigest); nil when there is none. The lane uses it to choose
// what it hands the reviewer, and judge-reviewed-push holds its rego to it.
func RequiredPriors(history []Round, self Round) []Prior {
	var earlier []Round
	for _, r := range history {
		if r.before(self) {
			earlier = append(earlier, r)
		}
	}
	sort.SliceStable(earlier, func(i, j int) bool { return earlier[i].before(earlier[j]) })
	var standing []Round
	for _, r := range earlier {
		if r.complete() && !lowersCritical(earlier, r) {
			standing = append(standing, r)
		}
	}
	// A round is carried only by a LATER standing round: two rounds with the
	// same (head, findingsDigest), a rerun that repeated its findings, do not
	// carry each other away.
	seen := map[Prior]bool{}
	var leaves []Prior
	for i, r := range standing {
		carried := false
		for _, later := range standing[i+1:] {
			for _, p := range later.Priors {
				carried = carried || p == r.id()
			}
		}
		if id := r.id(); !carried && !seen[id] {
			seen[id] = true
			leaves = append(leaves, id)
		}
	}
	sort.Slice(leaves, func(i, j int) bool {
		if leaves[i].Head != leaves[j].Head {
			return leaves[i].Head < leaves[j].Head
		}
		return leaves[i].FindingsDigest < leaves[j].FindingsDigest
	})
	return leaves
}

func (r Round) complete() bool {
	return (r.Verdict == VerdictApproved || r.Verdict == VerdictChangesRequested) && r.Scope == ScopeFull && !r.Partial
}

// lowersCritical reports whether r is below critical on a head that an earlier
// round found critical. The same head is identical code.
func lowersCritical(rounds []Round, r Round) bool {
	if r.Severity == "critical" {
		return false
	}
	for _, e := range rounds {
		if e.before(r) && e.Head == r.Head && e.Severity == "critical" {
			return true
		}
	}
	return false
}

// HeldToPrior is the admission rule: self carries exactly RequiredPriors (as a
// set), and when any earlier round of the change found self's own head
// critical, self is critical too: identical code cannot go from critical to
// approved by asking again, or by returning to it.
func HeldToPrior(history []Round, self Round) error {
	want := RequiredPriors(history, self)
	got := map[Prior]bool{}
	for _, p := range self.Priors {
		got[p] = true
	}
	same := len(got) == len(want)
	for _, p := range want {
		same = same && got[p]
	}
	var earlier []Round
	for _, r := range history {
		if r.before(self) {
			earlier = append(earlier, r)
		}
	}
	switch {
	case len(want) == 0 && len(self.Priors) > 0:
		return errors.New("the review names priors, but its change has no earlier signed review it could carry")
	case !same:
		return errors.New("the review did not carry its change's standing signed reviews (every earlier review no later one carries)")
	case lowersCritical(append(earlier, self), self):
		return errors.New("an earlier review of the same head was critical; a review of identical code cannot lower it")
	}
	return nil
}
