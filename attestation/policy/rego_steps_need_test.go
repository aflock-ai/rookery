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

// #19083: a step builds only the part of input.steps its rego can read. These
// tests run every policy twice, over the full context and over the selective
// one, and require the same verdict; they pin which shapes are understood and
// that everything else (dynamic access, whole-object use) falls back to the
// full context.

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

const (
	needTypeA = "https://example.com/needtest/a/v1"
	needTypeB = "https://example.com/needtest/b/v1"
	needTypeC = "https://example.com/needtest/c/v1"
)

// needAttestor is an attestor whose JSON is exactly data.
type needAttestor struct {
	typeName string
	data     map[string]interface{}
}

func (m *needAttestor) Name() string                                   { return "need" }
func (m *needAttestor) Type() string                                   { return m.typeName }
func (m *needAttestor) RunType() attestation.RunType                   { return "test" }
func (m *needAttestor) Attest(_ *attestation.AttestationContext) error { return nil }
func (m *needAttestor) Schema() *jsonschema.Schema                     { return nil }
func (m *needAttestor) MarshalJSON() ([]byte, error)                   { return json.Marshal(m.data) }

func needCollection(reference string, bodies ...attestation.CollectionAttestation) PassedCollection {
	return PassedCollection{Collection: source.CollectionVerificationResult{CollectionEnvelope: source.CollectionEnvelope{
		Reference:  reference,
		Collection: attestation.Collection{Name: "scan", Attestations: bodies},
	}}}
}

func needAtt(typ string, data map[string]interface{}) attestation.CollectionAttestation {
	return attestation.CollectionAttestation{Type: typ, Attestation: &needAttestor{typeName: typ, data: data}}
}

func needResults() map[string]StepResult {
	return map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{
		needCollection("ref-1",
			needAtt(needTypeA, map[string]interface{}{"verdict": "ok", "count": 3, "items": []interface{}{"x", "y"}}),
			needAtt(needTypeB, map[string]interface{}{"verdict": "ok", "blob": "big"}),
			needAtt(needTypeC, map[string]interface{}{"verdict": "ok"})),
		needCollection("ref-2",
			needAtt(needTypeA, map[string]interface{}{"verdict": "ok", "count": 4}),
			needAtt(needTypeB, map[string]interface{}{"verdict": "ok", "blob": "big"})),
	}}}
}

func needStep(modules ...string) Step {
	s := Step{Name: "gate", AttestationsFrom: []string{"scan"}}
	for i, m := range modules {
		s.Attestations = append(s.Attestations, Attestation{Type: "image", RegoPolicies: []RegoPolicy{{
			Name: fmt.Sprintf("m%d.rego", i), Module: []byte("package need\n" + m)}}})
	}
	return s
}

type needCase struct {
	name     string
	module   string
	fallback bool // the analysis must give up on pruning everything
}

func needCorpus() []needCase {
	a, b := `"`+needTypeA+`"`, `"`+needTypeB+`"`
	return []needCase{
		// Understood: ground step and type names.
		{"legacy ground read", `deny[msg] { input.steps.scan[` + a + `].verdict != "ok"; msg := "bad" }`, false},
		{"legacy ground read denies", `deny[msg] { input.steps.scan[` + a + `].count == 3; msg := "three" }`, false},
		{"legacy deep read", `deny[msg] { input.steps.scan[` + a + `].items[_] == "x"; msg := "x" }`, false},
		{"collections ground type", `deny[msg] { input.steps.scan.collections[_].attestations[` + a + `].verdict != "ok"; msg := "bad" }`, false},
		{"collections indexed", `deny[msg] { input.steps.scan.collections[0].attestations[` + b + `].blob != "big"; msg := "bad" }`, false},
		{"collections entry fields", `deny[msg] { input.steps.scan.collections[_].reference == "ref-2"; msg := "ref-2" }`, false},
		{"collections name", `deny[msg] { input.steps.scan.collections[_].name != "scan"; msg := "bad" }`, false},
		{"both views", `deny[msg] { input.steps.scan[` + a + `].count != input.steps.scan.collections[0].attestations[` + a + `].count; msg := "bad" }`, false},
		{"attestation only", `deny[msg] { input.attestation.id != "x"; msg := "bad" }`, false},
		{"missing type refuses", `deny[msg] { input.steps.scan["https://example.com/needtest/none/v1"].verdict != "ok"; msg := "bad" }`, false},
		{"missing step refuses", `deny[msg] { input.steps.nostep.x.y != "ok"; msg := "bad" }`, false},
		{"comprehension", `deny[msg] { n := count([c | c := input.steps.scan.collections[_].attestations[` + a + `]]); n != 2; msg := "bad" }`, false},
		{"every", `deny[msg] { not every c in input.steps.scan.collections { c.attestations[` + a + `].verdict == "ok" }; msg := "bad" }`, false},
		{"helper function", `ok(x) { x == "ok" }` + "\n" + `deny[msg] { not ok(input.steps.scan[` + a + `].verdict); msg := "bad" }`, false},
		{"missing field in kept type refuses", `deny[msg] { input.steps.scan[` + a + `].nope != 1; msg := "bad" }`, false},
		{"missing entry attestation refuses", `deny[msg] { input.steps.scan.collections[_].attestations["https://example.com/needtest/none/v1"].x != 1; msg := "bad" }`, false},
		{"missing entry field refuses", `deny[msg] { input.steps.scan.collections[_].nope != 1; msg := "bad" }`, false},
		{"negation on kept type", `deny[msg] { not input.steps.scan[` + a + `].verdict; msg := "bad" }`, false},
		{"negated missing type", `deny[msg] { not input.steps.scan["https://example.com/needtest/none/v1"]; msg := "no scan" }`, false},
		{"default and object.get with ground path", `deny[msg] { object.get(input.steps.scan[` + a + `], "nope", "d") != "d"; msg := "bad" }`, false},
		{"tsa time", `deny[msg] { not input.steps.scan.collections[_].tsaTime; msg := "bad" }`, false},
		// Not understood: all of input.steps is built.
		{"input.steps value", `deny[msg] { x := input.steps; count(x) != 1; msg := "bad" }`, true},
		{"count input.steps", `deny[msg] { count(input.steps) != 1; msg := "bad" }`, true},
		{"input value", `deny[msg] { x := input; x.attestation.id != "x"; msg := "bad" }`, true},
		{"step by variable", `deny[msg] { s := "scan"; input.steps[s][` + a + `].verdict != "ok"; msg := "bad" }`, true},
		{"iterate steps", `deny[msg] { input.steps[_][` + a + `].verdict != "ok"; msg := "bad" }`, true},
		{"walk input", `deny[msg] { walk(input, [_, v]); v == "never"; msg := "bad" }`, true},
		{"with input", `deny[msg] { x := input.attestation.id with input as {"attestation": {"id": "x"}}; x != "x"; msg := "bad" }`, true},
		{"with input.steps", `deny[msg] { x := input.steps.scan[` + a + `].verdict with input.steps.scan as {}; x != "ok"; msg := "bad" }`, true},
		{"import input", "import input.steps as st\n" + `deny[msg] { st.scan[` + a + `].verdict != "ok"; msg := "bad" }`, true},
		{"index computed from input", `deny[msg] { input.steps.scan[concat("", ["https://example.com/needtest/", "a/v1"])].verdict != "ok"; msg := "bad" }`, false},
		{"input as an index", `known := {{"attestation": {"id": "never"}, "steps": {}}}` + "\n" + `deny[msg] { known[input]; msg := "known input" }`, true},
		{"input as an index of a step ref", `known := {"x": 1}` + "\n" + `deny[msg] { known[input]; input.steps.scan[` + a + `].verdict != "ok"; msg := "bad" }`, true},
		{"unparseable", `deny[msg] { input.steps.scan[ ; }`, true},
	}
}

// A variable bound to a collections entry is followed when every use is a
// literal-field ref, and read as a whole-collections use when the entry escapes.
func needAliasCorpus() []needCase {
	a, b := `"`+needTypeA+`"`, `"`+needTypeB+`"`
	return []needCase{
		{"alias assign, attestation type", `deny[msg] { c := input.steps.scan.collections[_]; c.attestations[` + a + `].verdict != "ok"; msg := "bad" }`, false},
		{"alias unify, attestation type", `deny[msg] { c = input.steps.scan.collections[_]; c.attestations[` + a + `].verdict != "ok"; msg := "bad" }`, false},
		{"alias some-in", "import future.keywords.in\n" + `deny[msg] { some c in input.steps.scan.collections; c.attestations[` + b + `].blob != "big"; msg := "bad" }`, false},
		{"alias entry field", `deny[msg] { c := input.steps.scan.collections[_]; c.reference == "ref-2"; msg := "ref-2" }`, false},
		{"alias two uses", `deny[msg] { c := input.steps.scan.collections[0]; c.name != "scan"; c.attestations[` + a + `].count != 3; msg := "bad" }`, false},
		{"alias in comprehension", `deny[msg] { n := count([x | c := input.steps.scan.collections[_]; x := c.attestations[` + a + `]]); n != 2; msg := "bad" }`, false},
		{"alias missing field refuses", `deny[msg] { c := input.steps.scan.collections[_]; c.attestations[` + a + `].nope != 1; msg := "bad" }`, false},
		{"unification is not a binding", `deny[msg] { c = input.steps.scan.collections[_]; c.attestations[` + a + `].verdict != "ok"; msg := "bad" }`, false},
		{"a name a rule defines is not an alias", `blocked[x] { x := input.steps.scan.collections[1] }` + "\n" + `deny[msg] { blocked = input.steps.scan.collections[_]; msg := "matched" }`, false},
		{"a rule named like the alias", `c := {"reference": "ref-1"}` + "\n" + `deny[msg] { c := input.steps.scan.collections[_]; c.reference == "ref-2"; msg := "ref-2" }`, false},
		// The entry escapes: whole collections.
		{"alias copied", `deny[msg] { c := input.steps.scan.collections[_]; d := c; d.reference == "ref-2"; msg := "bad" }`, false},
		{"alias passed to a function", `ok(e) { e.reference == "ref-1" }` + "\n" + `deny[msg] { c := input.steps.scan.collections[_]; not ok(c); msg := "bad" }`, false},
		{"alias compared", `deny[msg] { c := input.steps.scan.collections[0]; d := input.steps.scan.collections[1]; c == d; msg := "same" }`, false},
		{"alias indexed by variable", `deny[msg] { c := input.steps.scan.collections[_]; k := "reference"; c[k] == "ref-9"; msg := "bad" }`, false},
		{"alias attestations by variable", `deny[msg] { c := input.steps.scan.collections[_]; some t; c.attestations[t].verdict != "ok"; msg := "bad" }`, false},
		{"alias count of attestations", `deny[msg] { c := input.steps.scan.collections[_]; count(c.attestations) != 3; msg := "bad" }`, false},
	}
}

// wholeStep and variable-type reads keep the whole step but not the others.
func needPartialCorpus() []needCase {
	a := `"` + needTypeA + `"`
	return []needCase{
		{"type by variable", `deny[msg] { t := ` + a + `; input.steps.scan[t].verdict != "ok"; msg := "bad" }`, false},
		{"whole step as value", `deny[msg] { count(input.steps.scan) < 1; msg := "bad" }`, false},
		{"object.get on step", `deny[msg] { object.get(input.steps.scan, ` + a + `, {}).verdict != "ok"; msg := "bad" }`, false},
		{"collections as value", `deny[msg] { count(input.steps.scan.collections) != 2; msg := "bad" }`, false},
		{"entry as value", `deny[msg] { c := input.steps.scan.collections[_]; c.attestations[` + a + `].verdict != "ok"; msg := "bad" }`, false},
		{"attestations as value", `deny[msg] { count(input.steps.scan.collections[0].attestations) != 3; msg := "bad" }`, false},
		{"attestation type by variable", `deny[msg] { some t; input.steps.scan.collections[0].attestations[t].verdict != "ok"; msg := "bad" }`, false},
	}
}

func evalWithContext(t *testing.T, step Step, need *stepsNeed) error {
	t.Helper()
	ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, need)
	require.NoError(t, err)
	var firstErr error
	for _, exp := range step.Attestations {
		if e := EvaluateRegoPolicy(imageAttestor(), exp.RegoPolicies, ctx); e != nil && firstErr == nil {
			firstErr = e
		}
	}
	return firstErr
}

func TestSelectiveStepsDecideLikeTheFullContext(t *testing.T) {
	for _, tc := range append(append(needCorpus(), needPartialCorpus()...), needAliasCorpus()...) {
		t.Run(tc.name, func(t *testing.T) {
			step := needStep(tc.module)
			need := stepRegoNeed(step)
			if tc.fallback {
				require.True(t, need.all, "a shape the analysis does not understand must build everything")
			}
			full := evalWithContext(t, step, nil)
			selective := evalWithContext(t, step, need)
			require.Equal(t, fmt.Sprint(full), fmt.Sprint(selective))
		})
	}
}

func TestSelectiveStepsBuildOnlyWhatIsRead(t *testing.T) {
	a := `"` + needTypeA + `"`
	t.Run("legacy read keeps one type and no collections", func(t *testing.T) {
		step := needStep(`deny[msg] { input.steps.scan[` + a + `].verdict != "ok"; msg := "bad" }`)
		ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
		require.NoError(t, err)
		scan := ctx["scan"].(map[string]interface{})
		require.Contains(t, scan, needTypeA)
		require.NotContains(t, scan, needTypeB)
		require.NotContains(t, scan, needTypeC)
		require.NotContains(t, scan, stepCollectionsKey)
	})
	t.Run("collections read keeps entries and one type, no legacy keys", func(t *testing.T) {
		step := needStep(`deny[msg] { input.steps.scan.collections[_].attestations[` + a + `].verdict != "ok"; msg := "bad" }`)
		ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
		require.NoError(t, err)
		scan := ctx["scan"].(map[string]interface{})
		require.NotContains(t, scan, needTypeA)
		entries := scan[stepCollectionsKey].([]interface{})
		require.Len(t, entries, 2)
		atts := entries[0].(map[string]interface{})["attestations"].(map[string]interface{})
		require.Contains(t, atts, needTypeA)
		require.NotContains(t, atts, needTypeB)
		require.NotContains(t, entries[0], "reference")
	})
	t.Run("an entry alias keeps one attestation type and no legacy keys", func(t *testing.T) {
		step := needStep(`deny[msg] { c := input.steps.scan.collections[_]; c.attestations[` + a + `].verdict != "ok"; msg := "bad" }`)
		ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
		require.NoError(t, err)
		scan := ctx["scan"].(map[string]interface{})
		require.NotContains(t, scan, needTypeA)
		atts := scan[stepCollectionsKey].([]interface{})[0].(map[string]interface{})["attestations"].(map[string]interface{})
		require.Contains(t, atts, needTypeA)
		require.NotContains(t, atts, needTypeB)
	})
	t.Run("an escaping entry keeps every attestation", func(t *testing.T) {
		step := needStep(`deny[msg] { c := input.steps.scan.collections[_]; d := c; d.reference == "ref-2"; msg := "bad" }`)
		ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
		require.NoError(t, err)
		atts := ctx["scan"].(map[string]interface{})[stepCollectionsKey].([]interface{})[0].(map[string]interface{})["attestations"].(map[string]interface{})
		require.Contains(t, atts, needTypeA)
		require.Contains(t, atts, needTypeB)
		require.Contains(t, atts, needTypeC)
	})
	t.Run("a policy that reads no step builds none of it", func(t *testing.T) {
		step := needStep(`deny[msg] { input.attestation.id != "x"; msg := "bad" }`)
		ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
		require.NoError(t, err)
		require.NotContains(t, ctx, "scan")
	})
	t.Run("a dynamic read of one step builds all of it and nothing else", func(t *testing.T) {
		step := needStep(`deny[msg] { t := ` + a + `; input.steps.scan[t].verdict != "ok"; msg := "bad" }`)
		ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
		require.NoError(t, err)
		full, err := buildStepRegoContextNeeded(step, needResults(), nil, nil)
		require.NoError(t, err)
		require.Equal(t, full, ctx)
	})
	t.Run("no rego modules builds everything", func(t *testing.T) {
		require.True(t, stepRegoNeed(Step{Name: "gate", AttestationsFrom: []string{"scan"}}).all)
	})
}

// Two different bodies of a type are ambiguous evidence whether or not the
// policy reads that type; a lone unread body is not even marshaled.
func TestSelectiveStepsKeepTheAmbiguityRefusal(t *testing.T) {
	results := map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{
		needCollection("ref-1",
			needAtt(needTypeA, map[string]interface{}{"verdict": "ok"}),
			needAtt(needTypeB, map[string]interface{}{"verdict": "one"}),
			needAtt(needTypeB, map[string]interface{}{"verdict": "two"})),
	}}}
	step := needStep(`deny[msg] { input.steps.scan["` + needTypeA + `"].verdict != "ok"; msg := "bad" }`)
	_, fullErr := buildStepRegoContextNeeded(step, results, nil, nil)
	require.Error(t, fullErr)
	_, selErr := buildStepRegoContextNeeded(step, results, nil, stepRegoNeed(step))
	require.Error(t, selErr, "an unread type's ambiguity must still refuse")
	require.Equal(t, fullErr.Error(), selErr.Error())
}

func TestStepRegoNeedUnionsEveryExpectedAttestation(t *testing.T) {
	step := needStep(
		`deny[msg] { input.steps.scan["`+needTypeA+`"].verdict != "ok"; msg := "bad" }`,
		`deny[msg] { input.steps.scan["`+needTypeB+`"].verdict != "ok"; msg := "bad" }`)
	ctx, err := buildStepRegoContextNeeded(step, needResults(), nil, stepRegoNeed(step))
	require.NoError(t, err)
	scan := ctx["scan"].(map[string]interface{})
	require.Contains(t, scan, needTypeA)
	require.Contains(t, scan, needTypeB)
	require.NotContains(t, scan, needTypeC)

	// One module the analysis cannot read makes the whole step full.
	step = needStep(
		`deny[msg] { input.steps.scan["`+needTypeA+`"].verdict != "ok"; msg := "bad" }`,
		`deny[msg] { count(input.steps) > 9; msg := "bad" }`)
	require.True(t, stepRegoNeed(step).all)
}
