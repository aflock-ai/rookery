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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const decTypeV04 = "https://aflock.ai/policy/v0.4"

func person(level string) map[string]any {
	return map[string]any{
		"type": "root",
		"certConstraint": map[string]any{
			"emails": []any{"alice@example.com"}, "roots": []any{"r"}, "minassurancelevel": level,
		},
	}
}

func decWaiver(w map[string]any, steps ...string) func(doc map[string]any) {
	return func(doc map[string]any) {
		for _, s := range steps {
			decStep(doc, s)["waiver"] = w
		}
	}
}

func goodWaiver() map[string]any {
	return map[string]any{"functionaries": []any{person("aal2")}, "maxTtl": "24h", "separate": true}
}

func decAdditions(a map[string]any) func(doc map[string]any) {
	return func(doc map[string]any) { doc["additions"] = a }
}

func goodAdditions() map[string]any {
	return map[string]any{
		"design-signed": map[string]any{"requesters": []any{"self"}},
		"person-review": map[string]any{"requesters": []any{"self"}, "functionaries": []any{person("aal3")}},
	}
}

func both(edits ...func(map[string]any)) func(map[string]any) {
	return func(doc map[string]any) {
		for _, e := range edits {
			e(doc)
		}
	}
}

func TestPolicyV04DecodesWaiverAndAdditions(t *testing.T) {
	raw := decPolicyJSON(t, "k", both(decWaiver(goodWaiver(), "secrets"), decAdditions(goodAdditions())))
	p := decode(t, decTypeV04, raw)
	requireRefused(t, p.CheckWaivers(), ReasonAdditionsNotEvaluated)
	require.NoError(t, decode(t, decTypeV04, decPolicyJSON(t, "k", decWaiver(goodWaiver(), "secrets"))).CheckWaivers(),
		"a waiver alone is honoured: an unread waiver only leaves a step unwaived")

	w := p.Steps["secrets"].Waiver
	require.NotNil(t, w)
	require.Equal(t, "24h", w.MaxTTL)
	require.True(t, w.Separate)
	require.Equal(t, "aal2", w.Functionaries[0].CertConstraint.MinAssuranceLevel)

	pr := p.Additions["person-review"]
	require.Equal(t, []string{RequesterSelf}, pr.Requesters)
	require.Len(t, pr.Functionaries, 1)
	require.Equal(t, "aal3", pr.Functionaries[0].CertConstraint.MinAssuranceLevel)

	// A round trip writes the same menu back.
	out, err := json.Marshal(p)
	require.NoError(t, err)
	again := decode(t, decTypeV04, out)
	require.Equal(t, p.Additions, again.Additions)
	require.Equal(t, p.Steps["secrets"].Waiver, again.Steps["secrets"].Waiver)
}

func TestWaiverAndAdditionsNeedThePolicyV04Stamp(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"waiver":    decWaiver(goodWaiver(), "secrets"),
		"additions": decAdditions(goodAdditions()),
	} {
		raw := decPolicyJSON(t, "k", edit)
		var unmarshaled Policy
		require.NoError(t, json.Unmarshal(raw, &unmarshaled))
		// v0.1 decodes leniently; the version check refuses it before evaluation.
		for typ, pol := range map[string]Policy{
			"v0.1":      decode(t, decTypeV01, raw),
			"unmarshal": unmarshaled,
		} {
			t.Run(name+"/"+typ, func(t *testing.T) {
				requireRefused(t, pol.CheckWaivers(), ReasonWaiverNeedsPolicyV04)
			})
		}
		// The strict versions refuse the member at decode.
		for _, typ := range []string{decTypeV02, PolicyPredicateV03} {
			_, err := DecodePolicyEnvelope(typ, raw)
			requireRefused(t, err, ReasonWaiverNeedsPolicyV04)
		}
	}
	// A verifier that predates v0.4 does not know v0.5 and refuses it.
	_, err := DecodePolicyEnvelope("https://aflock.ai/policy/v0.5", decPolicyJSON(t, "k", nil))
	requireRefused(t, err, ReasonPolicyTypeUnknown)
}

func TestVerifyRefusesAWaiverOutsideV04BeforeReadingEvidence(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, decWaiver(goodWaiver(), "secrets"))
	ok, results, src, err := verifyWith(t, key, decode(t, decTypeV01, raw), []string{"C-build"})
	requireRefused(t, err, ReasonWaiverNeedsPolicyV04)
	require.False(t, ok)
	require.Empty(t, results)
	require.Empty(t, src.searched, "refused before any evidence is searched")
}

// Review finding: a menu the engine parsed but did not apply let a step an
// agent's addition turns on be skipped. Until the engine reads
// policy-addition attestations, Verify refuses the policy before any evidence
// is read, the review evidence absent or not.
func TestVerifyRefusesAdditionsItCannotEvaluate(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, both(
		decAppliesTo("design-signed", "secrets"),
		decAdditions(map[string]any{"design-signed": map[string]any{"requesters": []any{"self"}}}),
	))
	ok, results, src, err := verifyWith(t, key, decode(t, decTypeV04, raw), []string{"C-build"},
		WithClassScope(ClassScope{Classes: []string{}}))
	requireRefused(t, err, ReasonAdditionsNotEvaluated)
	require.False(t, ok)
	require.Empty(t, results)
	require.Empty(t, src.searched, "refused before any evidence is searched")
}

// An additions member needs v0.4 whatever it holds, so a verifier from
// before and after this change agree on the same signed bytes. Under v0.4 an
// empty menu asks for nothing and is not refused.
func TestEmptyAdditionsStillNeedV04(t *testing.T) {
	raw := decPolicyJSON(t, "k", decAdditions(map[string]any{}))
	_, err := DecodePolicyEnvelope(PolicyPredicateV03, raw)
	requireRefused(t, err, ReasonWaiverNeedsPolicyV04)
	requireRefused(t, decode(t, decTypeV01, raw).CheckWaivers(), ReasonWaiverNeedsPolicyV04)
	require.NoError(t, decode(t, decTypeV04, raw).CheckWaivers())
	require.Equal(t, []string{"additions"}, StepsDeclaringWaiver(raw))
}

// Review finding: a waiver that does not run is no proof the step still
// runs. A v0.4 step with a waiver and no evidence fails verification.
func TestVerifyFailsAWaivableStepWithNoEvidence(t *testing.T) {
	key := newHsecKey(t)
	raw := decPolicyJSON(t, key.keyID, decWaiver(goodWaiver(), "secrets"))
	ok, results, _, err := verifyWith(t, key, decode(t, decTypeV04, raw), []string{"C-build"})
	require.NoError(t, err)
	require.False(t, ok)
	require.False(t, results["secrets"].HasPassed())
}

func TestPolicyV04CarriesV03AndV02Clauses(t *testing.T) {
	raw := decPolicyJSON(t, "k", both(decAppliesTo("critical", "secrets"), decAbout(StepAboutSource, "build")))
	p := decode(t, decTypeV04, raw)
	require.NoError(t, p.CheckAppliesTo())
	require.NoError(t, p.checkStepAbout())
}

func TestInvalidWaiversAndAdditionsAreRefused(t *testing.T) {
	waiver := func(edit func(w map[string]any)) func(map[string]any) {
		w := goodWaiver()
		edit(w)
		return decWaiver(w, "secrets")
	}
	additions := func(a map[string]any) func(map[string]any) { return decAdditions(a) }
	cases := map[string]struct {
		edit   func(map[string]any)
		reason string
	}{
		"no functionaries":      {waiver(func(w map[string]any) { w["functionaries"] = []any{} }), ReasonWaiverInvalid},
		"aal1 functionary":      {waiver(func(w map[string]any) { w["functionaries"] = []any{person("aal1")} }), ReasonWaiverInvalid},
		"no assurance pinned":   {waiver(func(w map[string]any) { w["functionaries"] = []any{person("")} }), ReasonWaiverInvalid},
		"one person, one agent": {waiver(func(w map[string]any) { w["functionaries"] = []any{person("aal2"), person("")} }), ReasonWaiverInvalid},
		"key with an assurance pin": {waiver(func(w map[string]any) {
			f := person("aal2")
			f["type"] = "publickey"
			w["functionaries"] = []any{f}
		}), ReasonWaiverInvalid},
		"zero maxTtl":               {waiver(func(w map[string]any) { w["maxTtl"] = "0s" }), ReasonWaiverInvalid},
		"negative maxTtl":           {waiver(func(w map[string]any) { w["maxTtl"] = "-1h" }), ReasonWaiverInvalid},
		"days are not Go":           {waiver(func(w map[string]any) { w["maxTtl"] = "1d" }), ReasonWaiverInvalid},
		"no maxTtl":                 {waiver(func(w map[string]any) { delete(w, "maxTtl") }), ReasonWaiverInvalid},
		"empty class":               {additions(map[string]any{"": map[string]any{"requesters": []any{"self"}}}), ReasonAdditionInvalid},
		"no requesters":             {additions(map[string]any{"x": map[string]any{"requesters": []any{}}}), ReasonAdditionInvalid},
		"requesters absent":         {additions(map[string]any{"x": map[string]any{}}), ReasonAdditionInvalid},
		"requester other than self": {additions(map[string]any{"x": map[string]any{"requesters": []any{"agent"}}}), ReasonAdditionInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := decode(t, decTypeV04, decPolicyJSON(t, "k", c.edit))
			requireRefused(t, p.CheckWaivers(), c.reason)
		})
	}
	for name, edit := range map[string]func(map[string]any){
		"requester is an object": additions(map[string]any{"x": map[string]any{"requesters": []any{person("aal2")}}}),
		"functionary unknown member": additions(map[string]any{"x": map[string]any{"functionaries": []any{
			map[string]any{"type": "root", "certConstraint": map[string]any{}, "zz": 1},
		}}}),
		"waiver unknown member":   waiver(func(w map[string]any) { w["requirement"] = "x" }),
		"additions entry unknown": additions(map[string]any{"x": map[string]any{"requesters": []any{"self"}, "who": "x"}}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodePolicyEnvelope(decTypeV04, decPolicyJSON(t, "k", edit))
			require.Error(t, err)
		})
	}
}

func TestStepsDeclaringWaiver(t *testing.T) {
	raw := decPolicyJSON(t, "k", both(decWaiver(goodWaiver(), "secrets"), decAdditions(goodAdditions())))
	require.Equal(t, []string{"secrets", "additions"}, StepsDeclaringWaiver(raw))
	require.Empty(t, StepsDeclaringWaiver(decPolicyJSON(t, "k", nil)))

	// Not a policy: a document with no steps, or no expires, declares no additions.
	require.Empty(t, StepsDeclaringWaiver([]byte(`{"additions":{"README.md":2}}`)))
	require.Empty(t, StepsDeclaringWaiver([]byte(`{"steps":{},"additions":{"README.md":2}}`)))
	require.Empty(t, StepsDeclaringWaiver([]byte(`{"steps":{"review":{"waiver":false}}}`)))
	// A v0.2 or v0.3 payload carrying a v0.4 member is refused at decode, null
	// included, as a verifier that predates v0.4 refuses it.
	for _, typ := range []string{decTypeV02, PolicyPredicateV03} {
		for name, edit := range map[string]func(map[string]any){
			"null additions": func(doc map[string]any) { doc["additions"] = nil },
			"null waiver":    func(doc map[string]any) { decStep(doc, "secrets")["waiver"] = nil },
		} {
			_, err := DecodePolicyEnvelope(typ, decPolicyJSON(t, "k", edit))
			require.Error(t, err, "%s under %s", name, typ)
			requireRefused(t, err, ReasonWaiverNeedsPolicyV04)
		}
	}
	// Case folds as in the policy decoder, and a malformed step hides nothing.
	folded := decPolicyJSON(t, "k", func(doc map[string]any) { decStep(doc, "secrets")["Waiver"] = goodWaiver() })
	require.Equal(t, []string{"secrets"}, StepsDeclaringWaiver(folded))
	badStep := decPolicyJSON(t, "k", both(decAdditions(goodAdditions()), func(doc map[string]any) {
		doc["steps"].(map[string]any)["odd"] = []any{}
	}))
	require.Equal(t, []string{"additions"}, StepsDeclaringWaiver(badStep))
	// A policy counts a member by its presence, null included.
	nullMenu := decPolicyJSON(t, "k", func(doc map[string]any) { doc["additions"] = nil })
	require.Equal(t, []string{"additions"}, StepsDeclaringWaiver(nullMenu))
	// Review finding: a malformed additions value neither hides a waiver nor
	// hides itself; the strict decoder then reports it.
	odd := decPolicyJSON(t, "k", both(decWaiver(goodWaiver(), "secrets"), func(doc map[string]any) { doc["additions"] = []any{} }))
	require.Equal(t, []string{"secrets", "additions"}, StepsDeclaringWaiver(odd))
	_, err := DecodePolicyEnvelope(decTypeV04, odd)
	require.Error(t, err)
}
