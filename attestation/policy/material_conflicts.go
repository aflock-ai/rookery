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

package policy

import (
	"fmt"
	"path"
	"sort"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The verifier rules for signed read conflicts
// (docs/design/planned/trace-material-read-conflicts.md, section 8.3). A path
// is matched exactly or after path.Clean, the alias rule untrackedMaterials
// applies, so "./src/A.java" cannot step around "src/A.java".

func sortedConflictPaths(conflicts map[string][]cryptoutil.DigestSet) []string {
	ps := make([]string, 0, len(conflicts))
	for p := range conflicts {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return ps
}

// conflictedLeaf reports a conflict path that the same step also lists as a
// material leaf.
func conflictedLeaf(mats map[string]cryptoutil.DigestSet, conflicts map[string][]cryptoutil.DigestSet) (string, bool) {
	if len(conflicts) == 0 || len(mats) == 0 {
		return "", false
	}
	clean := make(map[string]struct{}, len(mats))
	for p := range mats {
		clean[path.Clean(p)] = struct{}{}
	}
	for _, p := range sortedConflictPaths(conflicts) {
		if _, ok := clean[path.Clean(p)]; ok {
			return p, true
		}
	}
	return "", false
}

// compareConflicts refuses an edge whose upstream produced a path the step
// read with several contents, whichever contents those were.
func compareConflicts(conflicts map[string][]cryptoutil.DigestSet, arts map[string]cryptoutil.DigestSet) error {
	if len(conflicts) == 0 {
		return nil
	}
	clean := make(map[string]string, len(arts))
	for p := range arts {
		clean[path.Clean(p)] = p
	}
	for _, p := range sortedConflictPaths(conflicts) {
		ap, ok := clean[path.Clean(p)]
		if !ok {
			continue
		}
		return ErrConflictingMaterial{Path: p, Materials: conflicts[p], Artifact: arts[ap]}
	}
	return nil
}

// compareEdge is one artifactsFrom edge: the step's signed read conflicts
// first, then its leaves. The conflict checks run whatever the leaves are, so a
// step whose only reads of an artifact disagree cannot pass on an empty or
// unrelated leaf set.
func compareEdge(conflicts map[string][]cryptoutil.DigestSet, mats, arts map[string]cryptoutil.DigestSet) error {
	if p, ok := conflictedLeaf(mats, conflicts); ok {
		return fmt.Errorf("material %q is both a leaf and a read conflict", p)
	}
	if err := compareConflicts(conflicts, arts); err != nil {
		return err
	}
	return compareArtifacts(mats, arts)
}

// checkConflictsThenRequired runs after every edge has accepted an upstream.
// A conflict no accepted upstream produced is untracked, judged by
// allowedUntracked exactly as an untracked leaf. requiredArtifacts reads only
// the leaves, so a conflict can never satisfy a required pattern.
func checkConflictsThenRequired(step Step, conflicts map[string][]cryptoutil.DigestSet, mats map[string]cryptoutil.DigestSet, covered map[string]struct{}) error {
	if len(conflicts) > 0 {
		paths := make(map[string]cryptoutil.DigestSet, len(conflicts))
		for p := range conflicts {
			paths[p] = nil
		}
		if err := checkAllowedUntracked(step, paths, covered); err != nil {
			return err
		}
	}
	return checkRequiredArtifacts(step, mats, covered)
}
