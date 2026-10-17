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

package policy

import (
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
)

// Signed read conflicts (material/v0.4, #13477; design
// docs/design/planned/trace-material-read-conflicts.md 8.3). A step that read
// an artifact's path with two contents did not consume the artifact.

// conflictAttestor is a material attestation that also signs read conflicts.
type conflictAttestor struct {
	*lazyAttestor
	conflicts map[string][]cryptoutil.DigestSet
}

func (a *conflictAttestor) MaterialConflicts() map[string][]cryptoutil.DigestSet {
	return a.conflicts
}

// conflictChain builds source -> build (artifactsFrom=[source]): source
// produces srcProducts; build signs buildMats as leaves and conflicts.
func conflictChain(t *testing.T, allowed, required []string, srcProducts, buildMats map[string]cryptoutil.DigestSet, conflicts map[string][]cryptoutil.DigestSet) bool {
	t.Helper()
	verifier, keyID := earlyExitVerifier(t)
	products := make(map[string]attestation.Product, len(srcProducts))
	for p, d := range srcProducts {
		products[p] = attestation.Product{Digest: d}
	}
	src := lazyCollection(verifier, "source-1", "source", "",
		&lazyAttestor{AttName: "source-1", AttType: lazyAttType},
		&lazyAttestor{AttName: "source-1-prod", AttType: lazyChainAttType, products: products, inline: true})
	build := lazyCollection(verifier, "build-1", "build", "",
		&lazyAttestor{AttName: "build-1", AttType: lazyAttType},
		&conflictAttestor{
			lazyAttestor: &lazyAttestor{AttName: "build-1-mat", AttType: lazyChainAttType, materials: buildMats, inline: true},
			conflicts:    conflicts,
		})
	buildStep := lazyStep("build", keyID)
	buildStep.ArtifactsFrom = []string{"source"}
	buildStep.AllowedUntracked = allowed
	buildStep.RequiredArtifacts = required
	p := lazyPolicy(keyID, buildStep, lazyStep("source", keyID))
	pass, results := verifyUntrackedChain(t, p,
		newLazySource(map[string][]source.CollectionVerificationResult{"sha256:seed": {build, src}}))
	if !pass {
		t.Logf("rejections: %s", buildRejections(results))
	}
	return pass
}

// Rule 1 over its whole value space: whichever contents the step read, however
// the path is spelled, and whatever else the step consumed, a conflict on a
// produced path refuses the edge, with and without allowedUntracked hardening.
func TestConflictOnAProducedPathAlwaysRefuses(t *testing.T) {
	art := lazyDigest("a0a0")
	other := lazyDigest("b1b1")
	third := lazyDigest("c2c2")
	upstream := map[string]cryptoutil.DigestSet{"src/A.java": art, "src/B.java": other}

	reads := map[string][]cryptoutil.DigestSet{
		"neither equals the artifact":  {other, third},
		"one equals the artifact":      {art, third},
		"artifact listed first, twice": {art, other},
	}
	spellings := []string{"src/A.java", "./src/A.java", "src//A.java"}
	leaves := map[string]map[string]cryptoutil.DigestSet{
		"no leaves":                {},
		"a matching produced leaf": {"src/B.java": other},
		"an unproduced extra leaf": {"src/B.java": other, "/usr/lib/x.so": third},
	}
	for _, enforce := range []bool{false, true} {
		for rname, ds := range reads {
			for _, spelling := range spellings {
				for lname, mats := range leaves {
					name := fmt.Sprintf("enforce=%v/%s/%s/%s", enforce, rname, spelling, lname)
					t.Run(name, func(t *testing.T) {
						withHardening(t, HardeningOptions{EnforceAllowedUntracked: enforce})
						pass := conflictChain(t, []string{"**"}, nil, upstream, mats,
							map[string][]cryptoutil.DigestSet{spelling: ds})
						assert.False(t, pass, "a step that read src/A.java with two contents must not satisfy artifactsFrom")
					})
				}
			}
		}
	}
}

// Rule 3: a conflict no upstream produced is untracked, like a leaf.
func TestConflictOnAnUnproducedPathIsUntracked(t *testing.T) {
	art := lazyDigest("a0a0")
	upstream := map[string]cryptoutil.DigestSet{"src/A.java": art}
	mats := map[string]cryptoutil.DigestSet{"src/A.java": art}
	conflict := map[string][]cryptoutil.DigestSet{"/tmp/gen.sh": {lazyDigest("b1b1"), lazyDigest("c2c2")}}

	cases := []struct {
		name     string
		enforce  bool
		allowed  []string
		wantPass bool
	}{
		{"enforced, no pattern", true, nil, false},
		{"enforced, unmatched pattern", true, []string{"/usr/**"}, false},
		{"enforced, matched pattern", true, []string{"/tmp/**"}, true},
		{"warn only", false, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withHardening(t, HardeningOptions{EnforceAllowedUntracked: tc.enforce})
			assert.Equal(t, tc.wantPass, conflictChain(t, tc.allowed, nil, upstream, mats, conflict))
		})
	}

	// With no leaves at all, the conflict alone must still be judged.
	t.Run("enforced, conflict is the only material", func(t *testing.T) {
		withHardening(t, HardeningOptions{EnforceAllowedUntracked: true})
		assert.False(t, conflictChain(t, nil, nil, upstream, map[string]cryptoutil.DigestSet{}, conflict))
	})
}

// requiredArtifacts cannot be satisfied by a path the step read with several
// contents, even when the upstream never produced it and a pattern allows it.
func TestConflictNeverSatisfiesRequiredArtifacts(t *testing.T) {
	withHardening(t, HardeningOptions{EnforceAllowedUntracked: true})
	art := lazyDigest("a0a0")
	upstream := map[string]cryptoutil.DigestSet{"src/A.java": art}
	mats := map[string]cryptoutil.DigestSet{"src/A.java": art}
	conflict := map[string][]cryptoutil.DigestSet{"pom.xml": {lazyDigest("b1b1"), lazyDigest("c2c2")}}
	assert.False(t, conflictChain(t, []string{"**"}, []string{"pom.xml"}, upstream, mats, conflict))
	assert.True(t, conflictChain(t, []string{"**"}, []string{"src/*.java"}, upstream, mats, conflict))
}

// A predicate that gives a conflicted path a leaf contradicts itself.
func TestConflictThatIsAlsoALeafIsRefused(t *testing.T) {
	withHardening(t, HardeningOptions{})
	art := lazyDigest("a0a0")
	upstream := map[string]cryptoutil.DigestSet{"src/A.java": art, "src/B.java": art}
	for _, spelling := range []string{"src/B.java", "./src/B.java"} {
		t.Run(spelling, func(t *testing.T) {
			pass := conflictChain(t, nil, nil, upstream,
				map[string]cryptoutil.DigestSet{"src/A.java": art, "src/B.java": art},
				map[string][]cryptoutil.DigestSet{spelling: {lazyDigest("b1b1"), lazyDigest("c2c2")}})
			assert.False(t, pass)
		})
	}
}

// No conflicts: behaviour is exactly as before.
func TestNoConflictsLeavesTheChainUnchanged(t *testing.T) {
	withHardening(t, HardeningOptions{EnforceAllowedUntracked: true})
	art := lazyDigest("a0a0")
	upstream := map[string]cryptoutil.DigestSet{"src/A.java": art}
	assert.True(t, conflictChain(t, nil, nil, upstream, map[string]cryptoutil.DigestSet{"src/A.java": art}, nil))
	assert.False(t, conflictChain(t, nil, nil, upstream, map[string]cryptoutil.DigestSet{"src/A.java": lazyDigest("b1b1")}, nil))
}
