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

// #19083: input.steps is converted to OPA terms once per step context and
// shared by that step's attestor evaluations. These tests pin that the shared
// path builds the same input, that no evaluation changes the shared value, and
// that concurrent evaluations over it are race-free (run under -race).

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

func preparedTestContext() map[string]interface{} {
	trace := map[string]interface{}{"events": []interface{}{
		map[string]interface{}{"size": json.Number("4096"), "big": json.Number("9007199254740993")},
		map[string]interface{}{"size": json.Number("4096")},
	}}
	return map[string]interface{}{
		"build": map[string]interface{}{
			"trace": trace,
			"collections": []interface{}{map[string]interface{}{
				"reference": "ref", "name": "build",
				"attestations": map[string]interface{}{"trace": trace},
			}},
		},
		externalAttestationsContextKey: map[string]interface{}{"sbom": map[string]interface{}{"ok": true}},
		currentCollectionContextKey:    map[string]interface{}{regoTSATimeKey: "2026-11-13T00:00:00Z"},
	}
}

func imageAttestor() attestation.Attestor {
	return attestation.NewRawAttestation("image", json.RawMessage(`{"id":"sha256:abc"}`))
}

func TestPreparedStepsBuildTheSameInputAsPerEvaluationConversion(t *testing.T) {
	plain := preparedTestContext()
	prepared := withPreparedSteps(preparedTestContext())
	require.Contains(t, prepared, preparedStepsContextKey)

	data := map[string]interface{}{"id": "sha256:abc"}
	input := buildRegoInput(data, []map[string]interface{}{prepared})
	got, err := regoInputValue(data, []map[string]interface{}{prepared}, input)
	require.NoError(t, err)
	want, err := ast.InterfaceToValue(buildRegoInput(data, []map[string]interface{}{plain}))
	require.NoError(t, err)
	require.Zero(t, got.Compare(want), "got %v want %v", got, want)

	steps, ok := input.(map[string]interface{})["steps"].(map[string]interface{})
	require.True(t, ok)
	require.NotContains(t, steps, preparedStepsContextKey, "the cache key must never reach input.steps")
}

func TestPreparedStepsDecideLikeUnpreparedContexts(t *testing.T) {
	bodies := []string{
		`deny[msg] { input.attestation.id != "sha256:abc"; msg := "bad" }`,
		`deny[msg] { input.steps.build.trace.events[0].size != 4096; msg := "bad" }`,
		`deny[msg] { x := input.steps.build.collections[_].attestations.trace.events[_]; x.size != 4096; msg := "bad" }`,
		`deny[msg] { input.steps.build.trace.events[0].big != 9007199254740993; msg := "bad" }`,
		`deny[msg] { input.external.sbom.ok != true; msg := "bad" }`,
		`deny[msg] { input.collection.tsaTime != "2026-11-13T00:00:00Z"; msg := "bad" }`,
		`deny[msg] { input.steps["__prepared_steps__"]; msg := "leaked" }`,
		`deny[msg] { x := input.steps.build.extra with input.steps.build.extra as 1; x != 1; msg := "bad" }`,
		`deny[msg] { input.steps.build.trace.events[0].nope != 0; msg := "bad" }`,
		`deny[msg] { input.attestation.id == "sha256:abc"; msg := "denied on purpose" }`,
	}
	for i, body := range bodies {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			ps := []RegoPolicy{{Name: "p.rego", Module: []byte("package prep\n" + body)}}
			plain := EvaluateRegoPolicy(imageAttestor(), ps, preparedTestContext())
			shared := withPreparedSteps(preparedTestContext())
			for round := 0; round < 3; round++ {
				got := EvaluateRegoPolicy(imageAttestor(), ps, shared)
				require.Equal(t, fmt.Sprint(plain), fmt.Sprint(got), "round %d", round)
			}
		})
	}
}

// Evaluating, including a `with` rewrite of the shared steps, leaves the
// shared value exactly as it was.
func TestPreparedStepsAreNotChangedByEvaluation(t *testing.T) {
	shared := withPreparedSteps(preparedTestContext())
	prep := shared[preparedStepsContextKey].(*preparedSteps)
	ps := []RegoPolicy{{Name: "p.rego", Module: []byte("package prep\n" +
		`deny[msg] { x := input.steps.build.extra with input.steps.build.extra as 7; x != 7; msg := "bad" }`)}}
	require.NoError(t, EvaluateRegoPolicy(imageAttestor(), ps, shared))
	before := prep.steps.String()
	hash := prep.steps.Hash()
	for i := 0; i < 3; i++ {
		require.NoError(t, EvaluateRegoPolicy(imageAttestor(), ps, shared))
	}
	require.Equal(t, before, prep.steps.String())
	require.Equal(t, hash, prep.steps.Hash())
	require.NotContains(t, before, "extra", "the with rewrite must not have leaked into the shared value")
}

func TestPreparedStepsConvertOncePerContext(t *testing.T) {
	shared := withPreparedSteps(preparedTestContext())
	prep := shared[preparedStepsContextKey].(*preparedSteps)
	a, err := prep.value(map[string]interface{}{"build": map[string]interface{}{"x": "y"}})
	require.NoError(t, err)
	b, err := prep.value(map[string]interface{}{"other": "ignored"})
	require.NoError(t, err)
	require.True(t, a == b, "the second call must return the first conversion")
}

func TestPreparedStepsRaceFree(t *testing.T) {
	shared := withPreparedSteps(preparedTestContext())
	ps := []RegoPolicy{{Name: "p.rego", Module: []byte("package prep\n" +
		`deny[msg] { count(input.steps.build.collections[_].attestations.trace.events) != 2; msg := "bad" }`)}}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- EvaluateRegoPolicy(imageAttestor(), ps, shared)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestWithPreparedStepsLeavesEmptyAndStepLessContextsAlone(t *testing.T) {
	require.Nil(t, withPreparedSteps(nil))
	require.Empty(t, withPreparedSteps(map[string]interface{}{}))
	external := map[string]interface{}{externalAttestationsContextKey: map[string]interface{}{}}
	require.NotContains(t, withPreparedSteps(external), preparedStepsContextKey)
}

func TestGateMemoDigestIgnoresTheConversionCache(t *testing.T) {
	m := newGateMemo()
	a := m.forStep("s", withPreparedSteps(preparedTestContext()))
	b := m.forStep("s", withPreparedSteps(preparedTestContext()))
	require.Equal(t, a.prefix, b.prefix)
}

func TestBuildStepContextBuildsARepeatedDependencyOnce(t *testing.T) {
	results := map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{
		passedScan("b", "scan", "https://example.com/scan/v1"),
		passedScan("a", "scan", "https://example.com/scan/v1"),
	}}}
	once, err := buildStepContextChecked([]string{"scan"}, results)
	require.NoError(t, err)
	require.NotEmpty(t, once)
	for _, from := range [][]string{{"scan", "scan"}, {"scan", "missing", "scan"}} {
		again, err := buildStepContextChecked(from, results)
		require.NoError(t, err)
		require.Equal(t, once, again, "attestationsFrom %v", from)
	}
}
