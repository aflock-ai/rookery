// jade:ring local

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

package catalogtest

import (
	"path/filepath"
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/testkit"
)

// candidateRuns is how many times each fixture is replayed. With two
// candidates a map-order pick repeats by chance with probability 2^-(n-1).
const candidateRuns = 12

// TestEveryAttestorChoosesBetweenCandidatesDeterministically (#13101) walks
// the attestor registry and replays every product-mode fixture with a second,
// valid candidate beside the first (same bytes plus a newline). Each attestor
// must either refuse every time (govulncheck, semgrep) or sign the same
// predicate and subjects every time; one that ranges over the products map and
// keeps the first valid candidate signs a different report from run to run,
// and fails here.
func TestEveryAttestorChoosesBetweenCandidatesDeterministically(t *testing.T) {
	root := pluginsRoot(t)
	dirs, err := filepath.Glob(filepath.Join(root, "*", "testdata", "fixtures"))
	if err != nil {
		t.Fatalf("glob fixtures: %v", err)
	}
	byAttestor := map[string][]*testkit.Fixture{}
	for _, dir := range dirs {
		fxs, err := testkit.LoadFixtures(dir)
		if err != nil {
			t.Fatalf("load fixtures from %s: %v", dir, err)
		}
		for _, fx := range fxs {
			if fx.Mode == testkit.ModeProduct && fx.Expect.Exit == nil {
				byAttestor[fx.Attestor] = append(byAttestor[fx.Attestor], fx)
			}
		}
	}

	var covered []string
	for _, entry := range attestation.RegistrationEntries() {
		for _, fx := range byAttestor[entry.Name] {
			covered = append(covered, entry.Name)
			t.Run(fx.Attestor+"/"+fx.Name, func(t *testing.T) {
				testkit.AssertOneOutcomeWithTwoCandidates(t, fx, candidateRuns, withReplayedCommandRun)
			})
		}
	}
	if len(covered) == 0 {
		t.Fatalf("no registered attestor has a product-mode fixture under %s; the sweep checked nothing", root)
	}
	sort.Strings(covered)
	t.Logf("checked %d product-mode fixtures: %v", len(covered), covered)
}
