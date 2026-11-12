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
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
)

// MaxHitPaths bounds Hit.MatchedPaths. Hit.MatchedCount is exact.
const MaxHitPaths = 20

// Why an entry hit.
const (
	ReasonMatch      = "match"
	ReasonIncomplete = "incomplete-change-list"
	ReasonMalformed  = "malformed-pattern"
)

// Change is one changed path. OldPath is set for a rename. Status (A, M, D, R,
// T, ...) is informational: every entry in the change list, a mode change or a
// submodule update included, is a changed path and can match.
type Change struct {
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	Status  string `json:"status,omitempty"`
}

// Observed is the change list of one commit. Complete is false by default on
// purpose: a list nobody vouched for is treated as unreadable, and then every
// entry hits.
type Observed struct {
	Complete bool     `json:"complete"`
	Changes  []Change `json:"changes"`
}

// Hit says which entry produced a hit and why.
type Hit struct {
	Pattern      string   `json:"pattern"`
	Classes      []string `json:"classes"`
	Reason       string   `json:"reason"`
	MatchedPaths []string `json:"matched_paths"`
	MatchedCount int      `json:"matched_count"`
}

// Classification is the answer for one commit. Classes, Hits and every list in
// them are sorted, so the same input always gives the same bytes.
type Classification struct {
	MapDigest  string   `json:"map_digest"`
	Incomplete bool     `json:"incomplete"`
	Classes    []string `json:"classes"`
	Hits       []Hit    `json:"hits"`
}

// Classify returns the classes a change list touches. Rules:
//   - The classes are the union of every matching entry. No entry removes a
//     class another adds, and nothing depends on entry order.
//   - A rename matches on its old path or its new path.
//   - Matching ignores ASCII case. Pattern and paths are lower-cased A-Z only.
//   - Fail closed. A pattern buildinputs.MatchGlob cannot evaluate, or one that
//     MatchGlob and doublestar read differently, matches every changed path.
//     With no changed path there is nothing to hit, so a complete, empty change
//     list hits nothing; an incomplete one still hits every class. See
//     isMalformed.
//   - If the list is not Complete, every entry that has a class is a hit.
func (m ClassMap) Classify(o Observed) Classification {
	c := Classification{MapDigest: m.Digest(), Incomplete: !o.Complete, Classes: []string{}, Hits: []Hit{}}
	changes := make([]loweredChange, len(o.Changes))
	for i, ch := range o.Changes {
		changes[i] = loweredChange{asciiLower(ch.Path), asciiLower(ch.OldPath)}
	}
	classes := map[string]struct{}{}
	for _, e := range m.Entries {
		hit, ok := classifyEntry(e, o, changes)
		if !ok {
			continue
		}
		for _, k := range hit.Classes {
			classes[k] = struct{}{}
		}
		c.Hits = append(c.Hits, hit)
	}
	for k := range classes {
		c.Classes = append(c.Classes, k)
	}
	sort.Strings(c.Classes)
	sort.SliceStable(c.Hits, func(i, j int) bool {
		a, b := c.Hits[i], c.Hits[j]
		if a.Pattern != b.Pattern {
			return a.Pattern < b.Pattern
		}
		return strings.Join(a.Classes, "\x00") < strings.Join(b.Classes, "\x00")
	})
	return c
}

// isMalformed reports a pattern that matches every changed path. Besides the
// patterns MatchGlob refuses: braces, which it takes literally and so never
// matches where a brace-expanding glob would, and "[!", which MatchGlob reads as
// a class containing "!" while doublestar, the matcher watchpoints are written
// for, reads it as negation. Both would match less here than the author meant,
// which fails open, so they count as malformed.
func isMalformed(pattern string) bool {
	return buildinputs.ValidGlob(pattern) != nil || strings.ContainsAny(pattern, "{}") || strings.Contains(pattern, "[!")
}

type loweredChange struct{ path, old string }

// classifyEntry decides one entry: whether it is a hit, why, and on which paths.
func classifyEntry(e Entry, o Observed, changes []loweredChange) (Hit, bool) {
	ec := dedupe(e.Classes)
	if len(ec) == 0 {
		return Hit{}, false
	}
	pattern := asciiLower(e.Pattern)
	malformed := isMalformed(pattern)
	hit := Hit{Pattern: e.Pattern, Classes: ec, MatchedPaths: []string{}}
	switch {
	case malformed:
		hit.Reason = ReasonMalformed
	case !o.Complete:
		hit.Reason = ReasonIncomplete
	default:
		hit.Reason = ReasonMatch
	}
	var matched []string
	if o.Complete {
		matched = matchedPaths(pattern, malformed, o.Changes, changes)
		if len(matched) == 0 {
			return Hit{}, false
		}
	}
	hit.MatchedCount = len(matched)
	hit.MatchedPaths = append(hit.MatchedPaths, matched[:min(len(matched), MaxHitPaths)]...)
	return hit, true
}

// matchedPaths lists, sorted and de-duplicated, the changed paths a pattern
// hits. It records the path that matched: a rename's old path when only the
// old path matched, the new path when it matched (alone or with the old one).
// A malformed pattern hits every path, and records the new path.
func matchedPaths(pattern string, malformed bool, original []Change, lowered []loweredChange) []string {
	prefix := literalPrefix(pattern)
	seen := map[string]struct{}{}
	var matched []string
	for i, ch := range original {
		if ch.Path == "" {
			continue
		}
		hit := ch.Path
		if !malformed {
			newHit := globHit(pattern, prefix, lowered[i].path)
			if !newHit && !globHit(pattern, prefix, lowered[i].old) {
				continue
			}
			if !newHit {
				hit = ch.OldPath
			}
		}
		if _, dup := seen[hit]; !dup {
			seen[hit] = struct{}{}
			matched = append(matched, hit)
		}
	}
	sort.Strings(matched)
	return matched
}

func globHit(pattern, prefix, path string) bool {
	return path != "" && strings.HasPrefix(path, prefix) && buildinputs.MatchGlob(pattern, path)
}

// literalPrefix is the part of a pattern before its first metacharacter. Every
// path the pattern matches starts with it, so a path without it skips
// MatchGlob, which allocates per call. It only ever skips a certain miss.
func literalPrefix(pattern string) string {
	i := strings.IndexAny(pattern, "*?[\\")
	if i < 0 {
		return pattern
	}
	// "a/**" also matches "a": ** takes zero segments, so the slash before it
	// is not part of every match.
	if strings.HasPrefix(pattern[i:], "**") {
		return strings.TrimSuffix(pattern[:i], "/")
	}
	return pattern[:i]
}

func dedupe(in []string) []string {
	set := map[string]struct{}{}
	for _, s := range in {
		set[s] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// asciiLower lower-cases A-Z only, so another implementation can reproduce it
// without a Unicode table.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
