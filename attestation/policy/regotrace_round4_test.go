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

	"github.com/stretchr/testify/require"
)

const (
	// A negation inside a comprehension: `not ok` holds on {} so the
	// aggregate counts one element, the deny does not fire, and the policy
	// admits because x is missing.
	aggregateNegation = "package p\nok { input.x == 1 }\ndeny[msg] { count([1 | not ok]) == 0; msg := \"none\" }\n"

	// The bodies of a partial set add up: bad[\"extra\"] does not stand in
	// for bad[\"baseline\"], so one defined body forgives nothing in the other.
	partialSetBodies = "package p\nbad[\"baseline\"] { input.a == 1 }\nbad[\"extra\"] { input.b == 2 }\ndeny[msg] { count(bad) > 1; msg := \"two\" }\n"

	// Alternative definitions of one complete value do stand in for each
	// other.
	completeAlternatives = "package p\nlevel := input.level\nlevel := input.fallback\ndeny[msg] { level == \"high\"; msg := \"high\" }\n"
)

func round4Policies(m string) []RegoPolicy { return []RegoPolicy{{Name: "m0", Module: []byte(m)}} }

// The observer alone refuses both Codex round 4 examples.
func TestTraceRound4_ObserverRefusesWhatItMustNotForgive(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, module string
		input        map[string]interface{}
	}{
		{"negation inside an aggregate", aggregateNegation, map[string]interface{}{}},
		// Baseline: refused before the sibling rule narrowed too, so it does
		// not exercise the fix.
		{"partial set bodies, none defined", partialSetBodies, map[string]interface{}{}},
		// These two are the regression: one body defined forgave the other's
		// missing read (red on 5461c92).
		{"partial set bodies, baseline defined", partialSetBodies, map[string]interface{}{"a": float64(1)}},
		{"partial set bodies, extra defined", partialSetBodies, map[string]interface{}{"b": float64(2)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.Error(t, refuseUndefinedByTrace(ctx, round4Policies(c.module), c.input, tracePT, reachedMode))
		})
	}
}

// Alternatives of one complete value stay forgiven: this is the legitimate
// absence the sibling rule exists for.
func TestTraceRound4_CompleteAlternativesStayForgiven(t *testing.T) {
	ctx := context.Background()
	require.NoError(t, refuseUndefinedByTrace(ctx, round4Policies(completeAlternatives), map[string]interface{}{"fallback": "low"}, tracePT, reachedMode))
}

// The aggregate case reads its field in a helper, which the probe check does
// not follow (#19536 proposed that and was closed for this observer): it admits with the flag off,
// as today, and the observer refuses it with the flag on.
func TestTraceRound4_AggregateNegationRefusedWithTheFlag(t *testing.T) {
	att := rawAttestationFor(`{}`)
	for _, on := range []bool{false, true} {
		h := Hardening()
		h.EnforceRegoTraceUndefined = on
		withHardening(t, h)
		forgetStrictCaches(t)
		err := EvaluateRegoPolicyForPredicateType(att, tracePT, round4Policies(aggregateNegation))
		if !on {
			require.NoError(t, err)
			continue
		}
		require.Error(t, err)
		require.ErrorContains(t, err, "#9820")
	}
}

// When both checks refuse the reason carries both, probe first.
func TestTraceRound4_BothReasonsAreReported(t *testing.T) {
	h := Hardening()
	h.EnforceRegoTraceUndefined = true
	withHardening(t, h)
	forgetStrictCaches(t)
	both := "package p\ndeny[msg] { input.a == 1; msg := \"a\" }\ndeny[msg] { v := input.vulns[_]; v.sev != \"low\"; msg := \"b\" }\n"
	err := EvaluateRegoPolicyForPredicateType(rawAttestationFor(`{"vulns":[{"id":"b"}]}`), tracePT, round4Policies(both))
	require.Error(t, err)
	require.ErrorContains(t, err, "the trace check also refuses")
	again := EvaluateRegoPolicyForPredicateType(rawAttestationFor(`{"vulns":[{"id":"b"}]}`), tracePT, round4Policies(both))
	require.Equal(t, err.Error(), again.Error())
}
