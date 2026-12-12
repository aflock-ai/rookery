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
	"fmt"
	"path"
	"strings"
)

// EvidenceCarry is a release's declaration that the evidence of an earlier
// head of the same change may stand for the pushed head (docs/design/planned/
// rebase-carry.md). The engine does not read it: the platform that evaluates
// the release does, after the engine answered for the pushed head, and only
// from the signed policy, never from the head, the push or a runner.
//
// A release that does not declare it is evaluated for the pushed commit only,
// as before. A policy decoded by an engine that predates the field ignores it
// (the v0.1 decoder is lenient), which means no carry, never a wider one.
// +kubebuilder:object:generate=true
type EvidenceCarry struct {
	// Protected are path globs. A carry is refused when main changed any of
	// them between the earlier head's merge base and the pushed head's: a
	// build script, a lockfile or a policy main edited outside the change's
	// own files changes what the earlier head's evidence meant. `**` matches
	// any number of path segments, `*` and `?` stay inside one. Matching is
	// case-insensitive, as the lander's path policy is. At least one is
	// required: a release that protects nothing has not thought about it.
	Protected []string `json:"protected" jsonschema:"title=Protected paths,description=Globs main must not have changed since the earlier head's merge base for its evidence to carry,required"`
}

// MaxEvidenceCarryProtected bounds the declaration: it is read on every push.
const MaxEvidenceCarryProtected = 64

// Validate refuses a declaration the platform cannot apply safely.
func (e *EvidenceCarry) Validate() error {
	if e == nil {
		return nil
	}
	if len(e.Protected) == 0 {
		return fmt.Errorf("evidenceCarry: protected must list at least one path glob")
	}
	if len(e.Protected) > MaxEvidenceCarryProtected {
		return fmt.Errorf("evidenceCarry: protected lists %d globs, at most %d", len(e.Protected), MaxEvidenceCarryProtected)
	}
	for _, g := range e.Protected {
		if strings.TrimSpace(g) == "" || strings.HasPrefix(g, "/") || strings.Contains(g, "\\") {
			return fmt.Errorf("evidenceCarry: protected glob %q must be a non-empty relative path glob using /", g)
		}
		for _, seg := range strings.Split(g, "/") {
			if seg == "" {
				return fmt.Errorf("evidenceCarry: protected glob %q has an empty path segment", g)
			}
			if _, err := path.Match(seg, ""); err != nil {
				return fmt.Errorf("evidenceCarry: protected glob %q: %w", g, err)
			}
		}
	}
	return nil
}

// ProtectedHit reports the first of paths that a protected glob matches. A
// nil declaration protects nothing, and so carries nothing: callers must not
// ask a nil declaration (the release did not declare a carry).
func (e *EvidenceCarry) ProtectedHit(paths []string) (string, bool) {
	if e == nil {
		return "", false
	}
	globs := make([][]string, 0, len(e.Protected))
	for _, g := range e.Protected {
		globs = append(globs, strings.Split(strings.ToLower(g), "/"))
	}
	for _, p := range paths {
		segs := strings.Split(strings.ToLower(p), "/")
		for _, g := range globs {
			if globMatch(g, segs) {
				return p, true
			}
		}
	}
	return "", false
}

// globMatch matches path segments against glob segments, `**` standing for
// zero or more whole segments. An unmatchable segment pattern matches nothing.
func globMatch(glob, segs []string) bool {
	if len(glob) == 0 {
		return len(segs) == 0
	}
	if glob[0] == "**" {
		return globMatchAny(skipStars(glob), segs)
	}
	if len(segs) == 0 {
		return false
	}
	if ok, err := path.Match(glob[0], segs[0]); err != nil || !ok {
		return false
	}
	return globMatch(glob[1:], segs[1:])
}

// skipStars drops the leading `**` segments of a glob.
func skipStars(glob []string) []string {
	for len(glob) > 0 && glob[0] == "**" {
		glob = glob[1:]
	}
	return glob
}

// globMatchAny reports whether glob matches segs or any suffix of it; an empty glob after `**` matches everything.
func globMatchAny(glob, segs []string) bool {
	if len(glob) == 0 {
		return true
	}
	for i := 0; i <= len(segs); i++ {
		if globMatch(glob, segs[i:]) {
			return true
		}
	}
	return false
}
