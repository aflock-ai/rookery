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

package policy

import (
	"context"
	"encoding/json"
	"math/rand"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func decAppliesTo(class string, steps ...string) func(doc map[string]any) {
	return func(doc map[string]any) {
		for _, s := range steps {
			decStep(doc, s)["appliesTo"] = map[string]any{"class": class}
		}
	}
}

// verifyWith runs pol against evidence for refs, signed by key.
func verifyWith(t *testing.T, key hsecKey, pol Policy, refs []string, opts ...VerifyOption) (bool, map[string]StepResult, *hsecSource, error) {
	t.Helper()
	src := newHsecSource(key.verifier, refs...)
	all := append([]VerifyOption{WithVerifiedSource(src), WithSubjectDigests([]string{hsecC})}, opts...)
	ok, results, err := pol.Verify(context.Background(), all...)
	return ok, results, src, err
}

func decode(t *testing.T, pt string, raw []byte) Policy {
	t.Helper()
	p, err := DecodePolicyEnvelope(pt, raw)
	require.NoError(t, err)
	return p
}

func TestAppliesToNeedsThePolicyV03Stamp(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, decAppliesTo("critical", "secrets"))
	var unmarshaled Policy
	require.NoError(t, json.Unmarshal(raw, &unmarshaled))
	handBuilt := hsecPolicy(key.keyID, nil)
	s := handBuilt.Steps["secrets"]
	s.AppliesTo = &StepAppliesTo{Class: "critical"}
	handBuilt.Steps["secrets"] = s

	for name, pol := range map[string]Policy{
		"v0.1":        decode(t, decTypeV01, raw),
		"legacy v0.1": decode(t, decTypeLegacyV01, raw),
		"v0.2":        decode(t, decTypeV02, raw),
		"unmarshal":   unmarshaled,
		"hand-built":  handBuilt,
	} {
		t.Run(name, func(t *testing.T) {
			ok, results, src, err := verifyWith(t, key, pol, []string{"C-build"}, WithClassScope(ClassScope{}))
			requireRefused(t, err, ReasonAppliesToNeedsPolicyV03)
			require.False(t, ok)
			require.Empty(t, results)
			require.Empty(t, src.searched, "refused before any evidence is searched")
		})
	}
	// A verifier that predates v0.3 does not know the type and refuses it.
	_, err := DecodePolicyEnvelope("https://aflock.ai/policy/v0.4", raw)
	requireRefused(t, err, ReasonPolicyTypeUnknown)
	require.False(t, IsPolicyV01Type(PolicyPredicateV03))
}

func TestAppliesToSelectsStepsByClass(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, PolicyPredicateV03, decPolicyJSON(t, key.keyID, decAppliesTo("critical", "secrets")))
	buildOnly := []string{"C-build"}

	// Class not touched: the secrets step is not evaluated, and its missing evidence does not matter.
	ok, results, _, err := verifyWith(t, key, pol, buildOnly, WithClassScope(ClassScope{Classes: []string{"docs"}}))
	require.NoError(t, err)
	require.True(t, ok)
	require.Contains(t, results, "build")
	require.NotContains(t, results, "secrets")

	// Class touched: the step is required, and without its evidence the policy fails.
	ok, _, _, err = verifyWith(t, key, pol, buildOnly, WithClassScope(ClassScope{Classes: []string{"critical"}}))
	require.NoError(t, err)
	require.False(t, ok)

	// Incomplete change list: Classify hands over every class the map names, so
	// the step whose class the map names applies.
	ok, _, _, err = verifyWith(t, key, pol, buildOnly, WithClassScope(ClassScope{Classes: []string{"critical", "docs"}, Incomplete: true}))
	require.NoError(t, err)
	require.False(t, ok)

	// Incomplete, and the map names no "critical": the step cannot apply to any
	// path, so it is not demanded (the map, not the change list, decides).
	ok, _, _, err = verifyWith(t, key, pol, buildOnly, WithClassScope(ClassScope{Classes: []string{"docs"}, Incomplete: true}))
	require.NoError(t, err)
	require.True(t, ok)

	// Class touched and evidence present.
	ok, results, _, err = verifyWith(t, key, pol, []string{"C-build", "C-secrets-clean"}, WithClassScope(ClassScope{Classes: []string{"critical"}}))
	require.NoError(t, err)
	require.True(t, ok)
	require.Contains(t, results, "secrets")

	// No scope at all is refused, never read as "no classes".
	_, _, src, err := verifyWith(t, key, pol, buildOnly)
	requireRefused(t, err, ReasonClassScopeMissing)
	require.Empty(t, src.searched)
}

func TestPolicyWithEveryStepConditionalIsRefused(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, decAppliesTo("critical", "build", "secrets"))
	_, _, src, err := verifyWith(t, key, decode(t, PolicyPredicateV03, raw), []string{"C-build"}, WithClassScope(ClassScope{}))
	requireRefused(t, err, ReasonAllStepsConditional)
	require.Empty(t, src.searched)
}

func TestAppliesToRefusesAnEmptyClassAndConditionalReferences(t *testing.T) {
	key := newHsecKey(t)
	empty := decPolicyJSON(t, key.keyID, decAppliesTo("", "secrets"))
	_, _, _, err := verifyWith(t, key, decode(t, PolicyPredicateV03, empty), []string{"C-build"}, WithClassScope(ClassScope{}))
	requireRefused(t, err, ReasonAppliesToEmptyClass)

	// An always-required step reading a conditional step could depend on a step that was not required.
	refs := decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		decAppliesTo("critical", "secrets")(doc)
		decStep(doc, "build")["attestationsFrom"] = []any{"secrets"}
	})
	_, _, _, err = verifyWith(t, key, decode(t, PolicyPredicateV03, refs), []string{"C-build"}, WithClassScope(ClassScope{}))
	requireRefused(t, err, ReasonConditionalStepReferenced)
}

func TestApplicabilityIsMonotoneInClassesAndIncompleteAppliesEveryNamedClass(t *testing.T) {
	steps := map[string]Step{"always": {Name: "always"}}
	classes := []string{"a", "b", "c", "d"}
	for _, c := range classes {
		steps["s-"+c] = Step{Name: "s-" + c, AppliesTo: &StepAppliesTo{Class: c}}
	}
	pol := Policy{Steps: steps}
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 200; i++ {
		var small, large []string
		for _, c := range classes {
			if rng.Intn(2) == 0 {
				small = append(small, c)
				large = append(large, c)
			} else if rng.Intn(2) == 0 {
				large = append(large, c)
			}
		}
		a := pol.Applicability(&ClassScope{Classes: small})
		b := pol.Applicability(&ClassScope{Classes: large})
		for _, s := range a.Applied {
			require.True(t, slices.Contains(b.Applied, s), "%v applied under %v but not under the superset %v", s, small, large)
		}
		require.Contains(t, a.Applied, "always")
		full := pol.Applicability(&ClassScope{Classes: classes, Incomplete: true})
		require.Len(t, full.Applied, len(steps))
		require.Empty(t, full.NotApplicable)
		some := pol.Applicability(&ClassScope{Classes: []string{"a", "c"}, Incomplete: true})
		require.Equal(t, []string{"always", "s-a", "s-c"}, some.Applied)
	}
	a := pol.Applicability(&ClassScope{Classes: []string{"b"}, MapDigest: "sha256:x"})
	require.Equal(t, []string{"always", "s-b"}, a.Applied)
	require.Equal(t, []string{"s-a", "s-c", "s-d"}, a.NotApplicable)
	require.Equal(t, "sha256:x", a.MapDigest)
}
