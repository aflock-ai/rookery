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
	"testing"
	"time"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/stretchr/testify/require"
)

const (
	// The gate a release carries in a step: it admits an attestation with no
	// reftype and denies a tag.
	sectionGate = "package lint\n\ndeny[msg] {\n\tobject.get(input, \"reftype\", \"\") == \"tag\"\n\tmsg := \"tags are refused\"\n}\n"
	// A tenant human-request module as shipped (testifysec.rego's shape): it
	// imports the platform's library, which no release carries, and has no deny.
	sectionTenantModule = "package judge.humanrequest\n\nimport data.judge.humanrequest.lib\n\nneeds_person[r] {\n\tinput.action.type == \"delete\"\n\tr := lib.request(\"risky_action\", \"delete\", {})\n}\n"
	// The same without the library import: it compiles, and has no deny.
	sectionSelfContained = "package judge.humanrequest\n\nneeds_person[r] {\n\tinput.action.type == \"delete\"\n\tr := 1\n}\n"
	sectionLibModule     = "package judge.humanrequest.lib\n\nrequest(reason, name, detail) := {\"reason\": reason}\n"
)

// The premise that lets slice A land without a migration read
// (docs/design/planned/human-request.md, the release section): a human-request
// module in a step already refuses every push the gate would admit, before
// slice A, because the engine queries every module's deny together and an
// undefined deny (or a module that does not compile) refuses. So no bound
// release carrying one can be admitting pushes, and slice A's refusal only
// replaces that refusal with a clear one.
func TestHumanRequestModuleInAStepRefusesAPushTheGateAdmits(t *testing.T) {
	admitted := &lintAttestor{}
	gate := RegoPolicy{Name: "gate.rego", Module: []byte(sectionGate)}
	require.NoError(t, EvaluateRegoPolicy(admitted, []RegoPolicy{gate}), "the gate alone admits it")
	for name, src := range map[string]string{
		"tenant module importing the library": sectionTenantModule,
		"self-contained module":               sectionSelfContained,
		"the library itself":                  sectionLibModule,
	} {
		// evaluateRegoModules is the evaluation behind the slice-A package
		// check, so this keeps pinning what the engine itself does.
		err := evaluateRegoModules(admitted, admitted.Type(), []RegoPolicy{gate, {Name: "hr.rego", Module: []byte(src)}})
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), "humanRequest section", name)
	}
}

// Slice A: the verifier refuses a human-request module in a step with a
// message pointing at the section, whatever else the module set holds; a
// look-alike package is an ordinary module; and the section itself never
// reaches the push evaluation.
func TestPushEvaluationRefusesAHumanRequestModuleInAStep(t *testing.T) {
	admitted := &lintAttestor{}
	gate := RegoPolicy{Name: "gate.rego", Module: []byte(sectionGate)}
	for name, src := range map[string]string{
		"tenant module":         sectionTenantModule,
		"self-contained module": sectionSelfContained,
		"the library":           sectionLibModule,
		"a module with a deny":  "package judge.humanrequest\n\ndeny[msg] {\n\tmsg := \"x\"\n}\n",
	} {
		for _, modName := range []string{"hr.rego", ""} {
			mods := []RegoPolicy{gate, {Name: modName, Module: []byte(src)}}
			require.ErrorContains(t, EvaluateRegoPolicy(admitted, mods), "belongs in the policy's humanRequest section", name)
			require.ErrorContains(t, EvaluateRegoPolicyForPredicateType(admitted, admitted.Type(), mods), "humanRequest section", name)
		}
	}
	lookalike := RegoPolicy{Name: "x.rego", Module: []byte("package judge.humanrequestx\n\ndeny[msg] {\n\tfalse\n\tmsg := \"never\"\n}\n")}
	require.NoError(t, EvaluateRegoPolicy(admitted, []RegoPolicy{gate, lookalike}), "judge.humanrequestx is an ordinary package")
}

// The section is part of the policy document under every version, and
// decoding it changes nothing the push evaluation reads.
func TestHumanRequestSectionDecodesUnderEveryVersion(t *testing.T) {
	body := `{"expires":"2099-01-01T00:00:00Z","steps":{},"humanRequest":{"name":"testifysec.rego","module":"cGFja2FnZSBqdWRnZS5odW1hbnJlcXVlc3QK"}}`
	for _, pt := range []string{PolicyPredicate, LegacyPolicyPredicate, PolicyPredicateV02, PolicyPredicateV03, PolicyPredicateV04} {
		p, err := DecodePolicyEnvelope(pt, []byte(body))
		require.NoError(t, err, pt)
		require.NotNil(t, p.HumanRequest, pt)
		require.Equal(t, "testifysec.rego", p.HumanRequest.Name, pt)
		require.Equal(t, "package judge.humanrequest\n", string(p.HumanRequest.Module), pt)
	}
}

// The whole release is checked before any evidence is matched: a human-request
// module on an optional external attestation that no envelope matches, or on a
// step no collection reaches, still refuses verification.
func TestReleaseVerificationRefusesAHumanRequestModuleAnywhere(t *testing.T) {
	hr := []RegoPolicy{{Name: "hr.rego", Module: []byte(sectionSelfContained)}}
	gate := []RegoPolicy{{Name: "gate.rego", Module: []byte(sectionGate)}}
	optionalExternal := Policy{
		Expires: metav1.NewTime(time.Now().Add(time.Hour)),
		Steps:   map[string]Step{"build": {Name: "build", Attestations: []Attestation{{Type: "https://example.com/lint/v1", RegoPolicies: gate}}}},
		ExternalAttestations: map[string]ExternalAttestation{
			"vsa": {Name: "vsa", PredicateType: "https://slsa.dev/verification_summary/v1", RegoPolicies: hr, Required: false},
		},
	}
	unreachedStep := Policy{
		Expires: metav1.NewTime(time.Now().Add(time.Hour)),
		Steps: map[string]Step{
			"build":  {Name: "build", Attestations: []Attestation{{Type: "https://example.com/lint/v1", RegoPolicies: gate}}},
			"deploy": {Name: "deploy", Attestations: []Attestation{{Type: "https://example.com/other/v1", RegoPolicies: hr}}},
		},
	}
	for name, p := range map[string]Policy{"optional external": optionalExternal, "unreached step": unreachedStep} {
		require.ErrorContains(t, p.Validate(), "belongs in the policy's humanRequest section", name)
		_, _, _, err := p.VerifyWithExternals(context.Background(),
			WithVerifiedSource(&mockVerifiedSource{}),
			WithSubjectDigests([]string{"sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}))
		require.ErrorContains(t, err, "belongs in the policy's humanRequest section", name)
	}
}

// A module that declares a human-request package and does not parse is refused
// with its parse error, even on an optional external no envelope matches,
// where no evaluator would ever report it. Any other unparseable module there
// is left as before.
func TestReleaseVerificationRefusesAnUnparseableHumanRequestModule(t *testing.T) {
	policyWith := func(src string) Policy {
		return Policy{
			Expires: metav1.NewTime(time.Now().Add(time.Hour)),
			Steps:   map[string]Step{"build": {Name: "build", Attestations: []Attestation{{Type: "https://example.com/lint/v1", RegoPolicies: []RegoPolicy{{Name: "gate.rego", Module: []byte(sectionGate)}}}}}},
			ExternalAttestations: map[string]ExternalAttestation{
				"vsa": {Name: "vsa", PredicateType: "https://slsa.dev/verification_summary/v1", RegoPolicies: []RegoPolicy{{Name: "hr.rego", Module: []byte(src)}}, Required: false},
			},
		}
	}
	for _, src := range []string{
		"package judge.humanrequest\n\nneeds_person[r] {",
		"package judge.humanrequest.lib\n\nrequest(a {",
		"package judge[\"humanrequest\"]\n\nneeds_person[r] {",
	} {
		require.ErrorContains(t, policyWith(src).Validate(), "declares a human-request package and does not parse", src)
	}
	require.NoError(t, policyWith("package other\n\nbroken {").Validate(), "another unparseable module on an unmatched optional external is left as before")
}
