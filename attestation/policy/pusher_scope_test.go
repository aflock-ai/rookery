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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The policy predicate types, spelled literally (decode_envelope_test.go).
const (
	decTypeV03 = "https://aflock.ai/policy/v0.3"
	decTypeV05 = "https://aflock.ai/policy/v0.5"
)

const (
	pusherBuilder = "spiffe://platform.example.com/tenant/t1/agent/builder"
	pusherLane    = "spiffe://platform.example.com/tenant/t1/agent/lane"
)

func pusherChange(pusher string) VerifyOption {
	return WithChange(ChangeContext{Head: hsecC, Pusher: pusher})
}

func decUnlessPusher(pusher string, steps ...string) func(doc map[string]any) {
	return func(doc map[string]any) {
		for _, s := range steps {
			decStep(doc, s)["unlessPusher"] = pusher
		}
	}
}

func decOnlyPusher(pusher string, steps ...string) func(doc map[string]any) {
	return func(doc map[string]any) {
		for _, s := range steps {
			decStep(doc, s)["appliesTo"] = map[string]any{"pusher": pusher}
		}
	}
}

func decEdits(edits ...func(doc map[string]any)) func(doc map[string]any) {
	return func(doc map[string]any) {
		for _, e := range edits {
			e(doc)
		}
	}
}

// decRequiredExternal adds a required external no fixture satisfies, so it
// fails wherever it applies.
func decRequiredExternal(keyID string, edit map[string]any) func(doc map[string]any) {
	return func(doc map[string]any) {
		ext := map[string]any{
			"name": "review", "predicateType": "https://example.com/review/v1", "required": true,
			"functionaries": []any{map[string]any{"type": "publickey", "publickeyid": keyID}},
		}
		for k, v := range edit {
			ext[k] = v
		}
		doc["externalAttestations"] = map[string]any{"review": ext}
	}
}

func TestUnlessPusherSkipsTheStepForThatSignerOnly(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decUnlessPusher(pusherBuilder, "secrets")))
	buildOnly := []string{"C-build"}

	ok, results, _, err := verifyWith(t, key, pol, buildOnly, pusherChange(pusherBuilder))
	require.NoError(t, err)
	require.True(t, ok, "the builder is not held to the skipped step")
	require.Contains(t, results, "build")
	require.NotContains(t, results, "secrets", "a removed step is not evaluated")

	for _, other := range []string{pusherLane, pusherBuilder + "x", strings.ToUpper(pusherBuilder), pusherBuilder[:len(pusherBuilder)-1]} {
		ok, results, _, err = verifyWith(t, key, pol, buildOnly, pusherChange(other))
		require.NoError(t, err)
		require.False(t, ok, "%q is held to the step: the match is exact", other)
		require.Contains(t, results, "secrets")
	}
	ok, _, _, err = verifyWith(t, key, pol, []string{"C-build", "C-secrets-clean"}, pusherChange(pusherLane))
	require.NoError(t, err)
	require.True(t, ok)
}

func TestAppliesToPusherRequiresTheStepForThatSignerOnly(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decOnlyPusher(pusherBuilder, "secrets")))
	buildOnly := []string{"C-build"}

	ok, results, _, err := verifyWith(t, key, pol, buildOnly, pusherChange(pusherBuilder))
	require.NoError(t, err)
	require.False(t, ok, "the builder must supply its step")
	require.Contains(t, results, "secrets")

	ok, results, _, err = verifyWith(t, key, pol, buildOnly, pusherChange(pusherLane))
	require.NoError(t, err)
	require.True(t, ok)
	require.NotContains(t, results, "secrets")

	ok, _, _, err = verifyWith(t, key, pol, []string{"C-build", "C-secrets-clean"}, pusherChange(pusherBuilder))
	require.NoError(t, err)
	require.True(t, ok)
}

func TestPusherConditionOnAnExternal(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID,
		decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherBuilder})))
	ok, _, externals, err := pol.VerifyWithExternals(context.Background(), WithVerifiedSource(newHsecSource(key.verifier, "C-build", "C-secrets-clean")),
		WithSubjectDigests([]string{hsecC}), pusherChange(pusherBuilder))
	require.NoError(t, err)
	require.True(t, ok, "the builder is not held to the removed external")
	require.NotContains(t, externals, "review")

	// Every other signer is held to the required external, which no evidence satisfies.
	ok, _, _, err = pol.VerifyWithExternals(context.Background(), WithVerifiedSource(newHsecSource(key.verifier, "C-build", "C-secrets-clean")),
		WithSubjectDigests([]string{hsecC}), pusherChange(pusherLane))
	require.ErrorContains(t, err, `required external attestation "review"`)
	require.False(t, ok)

	only := decode(t, decTypeV05, decPolicyJSON(t, key.keyID,
		decRequiredExternal(key.keyID, map[string]any{"appliesTo": map[string]any{"pusher": pusherBuilder}})))
	ok, _, _, err = only.VerifyWithExternals(context.Background(), WithVerifiedSource(newHsecSource(key.verifier, "C-build", "C-secrets-clean")),
		WithSubjectDigests([]string{hsecC}), pusherChange(pusherBuilder))
	require.ErrorContains(t, err, `required external attestation "review"`)
	require.False(t, ok)
	ok, _, externals, err = only.VerifyWithExternals(context.Background(), WithVerifiedSource(newHsecSource(key.verifier, "C-build", "C-secrets-clean")),
		WithSubjectDigests([]string{hsecC}), pusherChange(pusherLane))
	require.NoError(t, err)
	require.True(t, ok, "an external that applies only to the builder is not asked of anyone else")
	require.NotContains(t, externals, "review")
}

func TestPusherConditionWithoutAPusherIsRefused(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decUnlessPusher(pusherBuilder, "secrets")))
	for name, opts := range map[string][]VerifyOption{
		"no change":           nil,
		"change, no pusher":   {pusherChange("")},
		"class scope, no one": {WithClassScope(ClassScope{Classes: []string{"critical"}})},
	} {
		t.Run(name, func(t *testing.T) {
			ok, results, src, err := verifyWith(t, key, pol, []string{"C-build", "C-secrets-clean"}, opts...)
			requireRefused(t, err, ReasonPusherNeedsChange)
			require.False(t, ok)
			require.Empty(t, results)
			require.Empty(t, src.searched, "refused before any evidence is searched")
		})
	}
}

func TestPusherConditionNeedsPolicyV05(t *testing.T) {
	key := newHsecKey(t)
	for name, edit := range map[string]func(map[string]any){
		"step unlessPusher":      decUnlessPusher(pusherBuilder, "secrets"),
		"step appliesTo.pusher":  decOnlyPusher(pusherBuilder, "secrets"),
		"step null unlessPusher": func(doc map[string]any) { decStep(doc, "secrets")["unlessPusher"] = nil },
		"external unlessPusher":  decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherBuilder}),
		"external appliesTo":     decRequiredExternal(key.keyID, map[string]any{"appliesTo": map[string]any{"pusher": pusherBuilder}}),
	} {
		raw := decPolicyJSON(t, key.keyID, edit)
		for _, typ := range []string{decTypeV02, decTypeV03, decTypeV04} {
			t.Run(name+"/"+typ, func(t *testing.T) {
				_, err := DecodePolicyEnvelope(typ, raw)
				requireRefused(t, err, ReasonPusherNeedsPolicyV05)
			})
		}
	}
	// v0.1 decodes leniently; Verify refuses the condition before any evidence is read.
	raw := decPolicyJSON(t, key.keyID, decUnlessPusher(pusherBuilder, "secrets"))
	for _, typ := range []string{decTypeV01, decTypeLegacyV01} {
		_, _, src, err := verifyWith(t, key, decode(t, typ, raw), []string{"C-build"}, pusherChange(pusherBuilder))
		requireRefused(t, err, ReasonPusherNeedsPolicyV05)
		require.Empty(t, src.searched)
	}
	// A hand-built policy never carries the v0.5 stamp.
	handBuilt := hsecPolicy(key.keyID, nil)
	s := handBuilt.Steps["secrets"]
	s.UnlessPusher = pusherBuilder
	handBuilt.Steps["secrets"] = s
	_, _, _, err := verifyWith(t, key, handBuilt, []string{"C-build"}, pusherChange(pusherBuilder))
	requireRefused(t, err, ReasonPusherNeedsPolicyV05)
	// A verifier that predates v0.5 does not know the type and refuses it.
	_, err = DecodePolicyEnvelope("https://aflock.ai/policy/v0.9", raw)
	requireRefused(t, err, ReasonPolicyTypeUnknown)
}

// An older predicate verifies exactly as before: the same verdict and steps
// with no change, with a change, and whoever pushed.
func TestOlderPredicatesIgnoreThePusher(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, nil)
	for _, typ := range []string{decTypeV01, decTypeV02, decTypeV03, decTypeV04, decTypeV05} {
		pol := decode(t, typ, raw)
		for _, refs := range [][]string{{"C-build"}, {"C-build", "C-secrets-clean"}} {
			want, wantResults, _, err := verifyWith(t, key, pol, refs)
			require.NoError(t, err)
			for _, pusher := range []string{"", pusherBuilder, pusherLane} {
				got, results, _, err := verifyWith(t, key, pol, refs, pusherChange(pusher))
				require.NoError(t, err, typ)
				require.Equal(t, want, got, "%s %v pusher %q", typ, refs, pusher)
				require.Equal(t, sortedNames(wantResults), sortedNames(results))
			}
		}
	}
}

// A condition present but empty or null is refused at decode: the decoded
// policy could not tell it from an absent one, and would verify without it.
func TestAnEmptyPusherConditionIsRefusedAtDecode(t *testing.T) {
	key := newHsecKey(t)
	for name, edit := range map[string]func(map[string]any){
		"empty unlessPusher":       decUnlessPusher("", "secrets"),
		"null unlessPusher":        func(doc map[string]any) { decStep(doc, "secrets")["unlessPusher"] = nil },
		"empty appliesTo.pusher":   decOnlyPusher("", "secrets"),
		"null appliesTo.pusher":    func(doc map[string]any) { decStep(doc, "secrets")["appliesTo"] = map[string]any{"pusher": nil} },
		"empty external unless":    decRequiredExternal(key.keyID, map[string]any{"unlessPusher": ""}),
		"empty external appliesTo": decRequiredExternal(key.keyID, map[string]any{"appliesTo": map[string]any{"pusher": ""}}),
		"null external appliesTo":  decRequiredExternal(key.keyID, map[string]any{"appliesTo": nil}),
		"null external unless":     decRequiredExternal(key.keyID, map[string]any{"unlessPusher": nil}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodePolicyEnvelope(decTypeV05, decPolicyJSON(t, key.keyID, edit))
			requireRefused(t, err, ReasonPusherConditionInvalid)
		})
	}
}

// A step with a class and a pusher condition the class scope would remove
// still needs the pusher: the check runs on the whole policy.
func TestPusherIsRequiredEvenWhenTheClassScopeRemovesTheConditionalStep(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "critical", "pusher": pusherBuilder}
	}))
	ok, _, src, err := verifyWith(t, key, pol, []string{"C-build"}, WithClassScope(ClassScope{Classes: []string{"docs"}}))
	requireRefused(t, err, ReasonPusherNeedsChange)
	require.False(t, ok)
	require.Empty(t, src.searched)
}

func TestPusherConditionShapeIsRefused(t *testing.T) {
	key := newHsecKey(t)
	cases := map[string]struct {
		edit   func(map[string]any)
		reason string
	}{
		"glob":           {decUnlessPusher("spiffe://platform.example.com/tenant/t1/agent/*", "secrets"), ReasonPusherConditionInvalid},
		"braces":         {decOnlyPusher("spiffe://x/{a,b}", "secrets"), ReasonPusherConditionInvalid},
		"whitespace":     {decUnlessPusher(pusherBuilder+" ", "secrets"), ReasonPusherConditionInvalid},
		"control":        {decUnlessPusher(pusherBuilder+"\x00", "secrets"), ReasonPusherConditionInvalid},
		"too long":       {decUnlessPusher("spiffe://"+strings.Repeat("a", 600), "secrets"), ReasonPusherConditionInvalid},
		"empty external": {decRequiredExternal(key.keyID, map[string]any{"appliesTo": map[string]any{}}), ReasonPusherConditionInvalid},
		"both on one step": {func(doc map[string]any) {
			decOnlyPusher(pusherBuilder, "secrets")(doc)
			decUnlessPusher(pusherLane, "secrets")(doc)
		}, ReasonPusherConditionConflict},
		"both on external": {decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherLane, "appliesTo": map[string]any{"pusher": pusherBuilder}}), ReasonPusherConditionConflict},
		"builder vacuous":  {decUnlessPusher(pusherBuilder, "build", "secrets"), ReasonPusherStepsVacuous},
		"everyone vacuous": {decOnlyPusher(pusherBuilder, "build", "secrets"), ReasonPusherStepsVacuous},
		"class only for builder": {decEdits(decUnlessPusher(pusherBuilder, "build"), func(doc map[string]any) {
			decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "critical", "pusher": pusherBuilder}
		}), ReasonPusherStepsVacuous},
		"step reads other condition": {decEdits(decUnlessPusher(pusherBuilder, "secrets"), func(doc map[string]any) {
			decStep(doc, "build")["attestationsFrom"] = []any{"secrets"}
		}), ReasonPusherConditionReferenced},
		"external reads other condition": {decEdits(decUnlessPusher(pusherBuilder, "secrets"),
			decRequiredExternal(key.keyID, map[string]any{"signerInput": true, "signersFrom": []any{"secrets"}})), ReasonPusherConditionReferenced},
		"step reads conditional external": {decEdits(
			decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherBuilder}),
			func(doc map[string]any) { decStep(doc, "build")["externalFrom"] = []any{"review"} }), ReasonPusherConditionReferenced},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, c.edit))
			requireRefused(t, pol.CheckPusherConditions(), c.reason)
			_, _, src, err := verifyWith(t, key, pol, []string{"C-build", "C-secrets-clean"}, pusherChange(pusherLane))
			requireRefused(t, err, c.reason)
			require.Empty(t, src.searched)
		})
	}

	// An optional step is no obligation, so it does not keep the builder from
	// passing on nothing (Validate refuses an unread optional step first, so
	// this is checked on the rule alone).
	optional := Policy{payloadVersion: policyVersionV05, Steps: map[string]Step{
		"build":   {Name: "build", UnlessPusher: pusherBuilder},
		"secrets": {Name: "secrets", Optional: true},
	}}
	requireRefused(t, optional.CheckPusherConditions(), ReasonPusherStepsVacuous)

	// A required external every signer owes is an obligation too: the builder
	// skipping every step still owes it. Skipping it as well is vacuous.
	owesReview := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decEdits(decUnlessPusher(pusherBuilder, "build", "secrets"),
		decRequiredExternal(key.keyID, nil))))
	require.NoError(t, owesReview.CheckPusherConditions())
	skipsAll := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decEdits(decUnlessPusher(pusherBuilder, "build", "secrets"),
		decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherBuilder}))))
	requireRefused(t, skipsAll.CheckPusherConditions(), ReasonPusherStepsVacuous)
	notRequired := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decEdits(decUnlessPusher(pusherBuilder, "build", "secrets"),
		decRequiredExternal(key.keyID, map[string]any{"required": false}))))
	requireRefused(t, notRequired.CheckPusherConditions(), ReasonPusherStepsVacuous)

	// Readers that share the condition are fine.
	shared := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		build := decStep(doc, "build")
		fixup := map[string]any{}
		for k, v := range build {
			fixup[k] = v
		}
		fixup["name"], fixup["appliesTo"] = "fixup", map[string]any{"pusher": pusherBuilder}
		doc["steps"].(map[string]any)["fixup"] = fixup
		decUnlessPusher(pusherBuilder, "build", "secrets")(doc)
		build["attestationsFrom"] = []any{"secrets"}
	}))
	require.NoError(t, shared.CheckPusherConditions())
}

// The two-branch release: a fix-up step only for the builder, a required
// review external for everyone else. A pusher-only appliesTo is no class
// condition, so "every step is conditional" does not refuse it, and each
// pusher is held to its own branch.
func TestFixupStepAndReviewExternalBranchesVerify(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		delete(doc["steps"].(map[string]any), "secrets")
		decOnlyPusher(pusherBuilder, "build")(doc)
		decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherBuilder})(doc)
	}))
	require.NoError(t, pol.CheckAppliesTo())
	require.NoError(t, pol.CheckPusherConditions())
	ok, _, externals, err := pol.VerifyWithExternals(context.Background(), WithVerifiedSource(newHsecSource(key.verifier, "C-build")),
		WithSubjectDigests([]string{hsecC}), pusherChange(pusherBuilder))
	require.NoError(t, err)
	require.True(t, ok, "the builder passes on its step alone")
	require.NotContains(t, externals, "review")
	ok, _, _, err = pol.VerifyWithExternals(context.Background(), WithVerifiedSource(newHsecSource(key.verifier, "C-build")),
		WithSubjectDigests([]string{hsecC}), pusherChange(pusherLane))
	require.ErrorContains(t, err, `required external attestation "review"`, "everyone else owes the review")
	require.False(t, ok)
}

// A step with a class and a pusher applies only when both hold; a policy
// whose only conditions are pusher conditions needs no class scope.
func TestClassAndPusherConditionsAreConjunctive(t *testing.T) {
	key := newHsecKey(t)
	pol := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "critical", "pusher": pusherBuilder}
	}))
	for _, c := range []struct {
		classes []string
		pusher  string
		applies bool
	}{
		{[]string{"critical"}, pusherBuilder, true},
		{[]string{"critical"}, pusherLane, false},
		{[]string{"docs"}, pusherBuilder, false},
		{nil, pusherLane, false},
	} {
		ok, results, _, err := verifyWith(t, key, pol, []string{"C-build"}, WithClassScope(ClassScope{Classes: c.classes}), pusherChange(c.pusher))
		require.NoError(t, err)
		require.Equal(t, !c.applies, ok, "%v %s", c.classes, c.pusher)
		_, present := results["secrets"]
		require.Equal(t, c.applies, present, "%v %s", c.classes, c.pusher)
	}

	pusherOnly := decode(t, decTypeV05, decPolicyJSON(t, key.keyID, decUnlessPusher(pusherBuilder, "secrets")))
	ok, _, _, err := verifyWith(t, key, pusherOnly, []string{"C-build"}, pusherChange(pusherBuilder))
	require.NoError(t, err, "no class scope is needed for pusher conditions alone")
	require.True(t, ok)
}

// v0.5 carries everything v0.4 does: a waiver decodes and checks.
func TestPolicyV05CarriesV04Members(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		decStep(doc, "secrets")["waiver"] = map[string]any{
			"functionaries": []any{map[string]any{"type": "root", "certConstraint": map[string]any{"minassurancelevel": "aal2"}}},
			"maxTtl":        "24h",
		}
	})
	pol := decode(t, decTypeV05, raw)
	require.NoError(t, pol.CheckWaivers())
	_, err := DecodePolicyEnvelope(decTypeV03, raw)
	requireRefused(t, err, ReasonWaiverNeedsPolicyV04)
}

func TestStepsDeclaringPusher(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, decEdits(decUnlessPusher(pusherBuilder, "secrets"),
		decRequiredExternal(key.keyID, map[string]any{"unlessPusher": pusherBuilder})))
	require.Equal(t, []string{"externalAttestations.review", "secrets"}, StepsDeclaringPusher(raw))
	require.Empty(t, StepsDeclaringPusher(decPolicyJSON(t, key.keyID, nil)))
	draft, err := json.Marshal(map[string]any{"steps": map[string]any{"a": map[string]any{"unlessPusher": "x"}}})
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, StepsDeclaringPusher(draft), "a hand-authored draft declares it too")
	require.Empty(t, StepsDeclaringPusher([]byte("not json")))
}
