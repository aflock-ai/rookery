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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// The prior rule over a change's signed history (judge
// docs/design/planned/review-severity-stability.md, decisions 8 and 10).

func rv(head, digest string, minute int, severity string, priors ...Round) Round {
	r := Round{
		Head: strings.Repeat(head, 40)[:40], FindingsDigest: strings.Repeat(digest, 64)[:64], Severity: severity,
		Verdict: VerdictApproved, Scope: ScopeFull,
		At: time.Date(2026, 11, 26, 3, minute, 0, 0, time.UTC), StatementDigest: strings.Repeat(digest, 64)[:64],
	}
	if severity == "critical" {
		r.Verdict = VerdictChangesRequested // as the runner signs a critical
	}
	for _, p := range priors {
		r.Priors = append(r.Priors, p.id())
	}
	return r
}

func ids(rs ...Round) []Prior {
	out := make([]Prior, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.id())
	}
	return out
}

func TestRequiredPriorsFirstReviewHasNone(t *testing.T) {
	assert.Nil(t, RequiredPriors(nil, rv("c", "3", 9, "clean")))
}

func TestRequiredPriorsIsTheLastLink(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	b := rv("b", "2", 2, "suggestion", a)
	assert.Equal(t, ids(b), RequiredPriors([]Round{a, b}, rv("c", "3", 9, "clean")))
}

// Siblings that raced from one predecessor are both carried: a critical from
// either holds (Cole, 2026-11-26).
func TestRequiredPriorsCarriesRacingSiblings(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	clean := rv("b", "2", 2, "suggestion", a)
	crit := rv("b", "4", 3, "critical", a)
	assert.Equal(t, ids(clean, crit), RequiredPriors([]Round{a, clean, crit}, rv("c", "3", 9, "clean")))
	// Two first reviews of one head, no prior: both are carried.
	x := rv("a", "5", 1, "suggestion")
	y := rv("a", "6", 2, "critical")
	assert.Equal(t, ids(x, y), RequiredPriors([]Round{x, y}, rv("b", "7", 9, "clean")))
}

// A review that skipped its predecessor does not hide it: both are carried.
func TestRequiredPriorsKeepsWhatASkippingReviewLeftOut(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	skipped := rv("b", "2", 2, "clean")
	assert.Equal(t, ids(a, skipped), RequiredPriors([]Round{a, skipped}, rv("c", "3", 9, "clean")))
}

// A late sibling, signed after the next level started, still stands.
func TestRequiredPriorsKeepsALateSibling(t *testing.T) {
	a := rv("a", "1", 1, "suggestion")
	b1 := rv("b", "2", 2, "suggestion", a)
	c := rv("c", "3", 3, "suggestion", b1)
	b2 := rv("d", "4", 4, "critical", a)
	assert.Equal(t, ids(c, b2), RequiredPriors([]Round{a, b1, c, b2}, rv("e", "5", 9, "clean")))
}

// A rerun that lowered a critical on identical code was refused: it stands for
// nothing, so the critical it carried stays to be carried.
func TestRequiredPriorsIgnoresALoweredRerun(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	lowered := rv("a", "2", 2, "suggestion", a)
	assert.Equal(t, ids(a), RequiredPriors([]Round{a, lowered}, rv("a", "3", 9, "critical")))
}

func TestRequiredPriorsStopsBeforeTheCandidate(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	self := rv("c", "3", 5, "clean", a)
	later := rv("b", "2", 7, "clean", a)
	assert.Equal(t, ids(a), RequiredPriors([]Round{a, later}, self))
	tie := rv("b", "0", 5, "clean", a) // same time, smaller digest: before self
	assert.Equal(t, ids(tie), RequiredPriors([]Round{a, tie}, self))
}

func TestHeldToPrior(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	b := rv("b", "2", 2, "suggestion", a)
	b2 := rv("d", "4", 3, "suggestion", a)
	cases := []struct {
		name    string
		history []Round
		self    Round
		want    string
	}{
		{"first, no prior", nil, rv("c", "3", 9, "clean"), ""},
		{"first, names a prior", nil, rv("c", "3", 9, "clean", a), "no earlier signed review"},
		{"skipped the prior", []Round{a}, rv("c", "3", 9, "clean"), "did not carry"},
		{"carried the prior", []Round{a}, rv("c", "3", 9, "suggestion", a), ""},
		{"carried one sibling of two", []Round{a, b, b2}, rv("c", "3", 9, "suggestion", b), "did not carry"},
		{"carried both siblings", []Round{a, b, b2}, rv("c", "3", 9, "suggestion", b2, b), ""},
		{"same head critical approved away", []Round{a}, rv("a", "3", 9, "suggestion", a), "same head"},
		{"same head critical held", []Round{a}, rv("a", "3", 9, "critical", a), ""},
		{"return to a critical head", []Round{a, b}, rv("a", "3", 9, "suggestion", b), "same head"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := HeldToPrior(c.history, c.self)
			if c.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, c.want)
		})
	}
}

// A rerun that repeated its findings has the same (head, findingsDigest) as
// the round it carried; it does not carry itself away, so the critical stays.
func TestRequiredPriorsRepeatedFindingsDoNotCancel(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	again := rv("a", "1", 2, "critical", a)
	again.StatementDigest = strings.Repeat("9", 64)
	assert.Equal(t, ids(a), RequiredPriors([]Round{a, again}, rv("b", "2", 9, "clean")))
}

// An incomplete review stands for nothing: the prior it carried is still owed.
func TestRequiredPriorsIgnoresAnIncompleteReview(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	inc := rv("b", "2", 2, "unknown", a)
	inc.Verdict = VerdictIncomplete
	assert.Equal(t, ids(a), RequiredPriors([]Round{a, inc}, rv("c", "3", 9, "clean")))
	partial := rv("b", "4", 3, "suggestion", a)
	partial.Scope = ScopePartial
	assert.Equal(t, ids(a), RequiredPriors([]Round{a, partial}, rv("c", "3", 9, "clean")))
}

// A review that left files out (Partial) read part of the change: it never
// stands, so the critical it carried stays owed by the next review, and a
// later review cannot discharge it by carrying only the partial one.
func TestRequiredPriorsAPartialReviewRetiresNothing(t *testing.T) {
	a := rv("a", "1", 1, "critical")
	b := rv("b", "2", 2, "suggestion", a)
	b.Partial = true
	assert.Equal(t, ids(a), RequiredPriors([]Round{a, b}, rv("c", "3", 9, "clean")))
	assert.Error(t, HeldToPrior([]Round{a, b}, rv("c", "3", 9, "clean", b)), "carrying only the partial review")
	assert.NoError(t, HeldToPrior([]Round{a, b}, rv("c", "3", 9, "clean", a)))
}
