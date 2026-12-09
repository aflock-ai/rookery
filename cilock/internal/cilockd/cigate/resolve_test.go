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

package cigate

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/require"
)

func byName(steps []cilockd.CIStep) map[string]cilockd.CIStep {
	m := map[string]cilockd.CIStep{}
	for _, s := range steps {
		m[s.Name] = s
	}
	return m
}

func TestResolveStepsRunsOnlyWhatThePolicyPins(t *testing.T) {
	pinned := pinStep(pinModule(regoList([]string{"go", "test", "./..."})))
	loose := policy.Step{Name: "loose", Attestations: []policy.Attestation{{Type: commandrun.V02PredicateType, RegoPolicies: []policy.RegoPolicy{
		{Name: "a.rego", Module: []byte("package loose\n\ndeny[msg] { startswith(input.cmd[0], \"go\"); msg := \"x\" }\n")}}}}}
	noCmd := policy.Step{Name: "nocmd", Attestations: []policy.Attestation{{Type: "https://aflock.ai/attestations/git/v0.1"}}}
	odd := pinStep(pinModule(regoList([]string{"make"})))
	odd.Attestations = append(odd.Attestations, policy.Attestation{Type: "https://aflock.ai/attestations/test-results/v0.1"})
	pol := policy.Policy{Steps: map[string]policy.Step{"unit": pinned, "loose": loose, "nocmd": noCmd, "odd": odd}}

	got := ResolveSteps(context.Background(), pol)
	require.Len(t, got, 4)
	for i := 1; i < len(got); i++ {
		require.Less(t, got[i-1].Name, got[i].Name, "steps are in name order")
	}
	m := byName(got)
	u := m["unit"]
	require.Nil(t, u.NotRunnable)
	require.Equal(t, []string{"go", "test", "./..."}, u.Argv)
	require.Equal(t, []string{"environment", "git"}, u.Attestors, "command-run is the wrapped command, not a flag")
	require.Equal(t, ReasonPinNotProved, m["loose"].NotRunnable.Code)
	require.Equal(t, ReasonNoCommand, m["nocmd"].NotRunnable.Code)
	require.Equal(t, ReasonAttestor, m["odd"].NotRunnable.Code)
	for _, name := range []string{"loose", "nocmd", "odd"} {
		require.Empty(t, m[name].Argv, "a step that is not runnable carries no argv")
		require.Empty(t, m[name].Attestors)
	}
}

// An attestation type is matched exactly: another version of an attestor, or a
// lookalike, is a measurement the policy did not name.
func TestResolveStepsMapsAttestationTypesExactly(t *testing.T) {
	for _, typ := range []string{
		"https://aflock.ai/attestations/git/v0.2",
		"https://aflock.ai/attestations/git/v0.1/",
		"https://aflock.ai/attestations/GIT/v0.1",
		"https://aflock.ai/attestations/material/v0.1",
		"https://aflock.ai/attestations/product/v0.4",
		"https://aflock.ai/attestations/sarif/v0.1",
		"git",
		"",
	} {
		s := pinStep(pinModule(regoList([]string{"make"})))
		s.Attestations = append(s.Attestations, policy.Attestation{Type: typ})
		got := ResolveSteps(context.Background(), policy.Policy{Steps: map[string]policy.Step{"s": s}})
		require.NotNil(t, got[0].NotRunnable, "type %q must not run", typ)
		require.Equal(t, ReasonAttestor, got[0].NotRunnable.Code)
	}
}

func TestResolveStepsBoundsTheNumberOfSteps(t *testing.T) {
	steps := map[string]policy.Step{}
	for i := 0; i < maxGateSteps+3; i++ {
		steps[fmt.Sprintf("s%03d", i)] = pinStep(pinModule(regoList([]string{"make", fmt.Sprint(i)})))
	}
	got := ResolveSteps(context.Background(), policy.Policy{Steps: steps})
	require.Len(t, got, maxGateSteps+3, "no step is dropped")
	for i, s := range got {
		if i < maxGateSteps {
			require.Nil(t, s.NotRunnable, s.Name)
		} else {
			require.Equal(t, ReasonTooManySteps, s.NotRunnable.Code, s.Name)
		}
	}
}

// What the agent reads about a step that cannot run never quotes the policy.
func TestResolveStepsRefusalTextIsConstant(t *testing.T) {
	secret := "SECRET-ARGV-ELEMENT"
	s := pinStep(strings.Replace(pinModule(regoList([]string{"make", secret})), "input.cmd != expected", "input.cmd != expected; contains(input.cmd[1], \"x\")", 1))
	got := ResolveSteps(context.Background(), policy.Policy{Steps: map[string]policy.Step{"s": s}})
	require.NotNil(t, got[0].NotRunnable)
	require.NotContains(t, got[0].NotRunnable.Why, secret)
	require.NotContains(t, got[0].NotRunnable.Why, "make")
}
