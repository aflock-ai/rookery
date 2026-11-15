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

// Every package carries a deny rule (the engine refuses one that has none).
// Two packages each define `value`. Iterating data.sources[k].value enters
// both from one expression, so they share a call group, but they are two
// rules, not alternative bodies of one: one defined `value` must not excuse
// the other's missing read. Codex round 6.
const (
	sourcesA   = "package sources.a\nvalue := input.present\ndeny[msg] { false; msg := \"none\" }\n"
	sourcesB   = "package sources.b\nvalue := input.missing\ndeny[msg] { false; msg := \"none\" }\n"
	sourcesDen = "package p\ndeny[msg] { count([v | v := data.sources[k].value]) > 2; msg := \"many\" }\n"
)

func sourcesPolicies() []RegoPolicy {
	return []RegoPolicy{
		{Name: "a", Module: []byte(sourcesA)},
		{Name: "b", Module: []byte(sourcesB)},
		{Name: "p", Module: []byte(sourcesDen)},
	}
}

func TestTraceRound6_SameNamedRulesInTwoPackagesAreNotSiblings(t *testing.T) {
	ctx := context.Background()
	t.Run("only present supplied refuses", func(t *testing.T) {
		err := refuseUndefinedByTrace(ctx, sourcesPolicies(), map[string]interface{}{"present": float64(1)}, tracePT, reachedMode)
		require.Error(t, err)
		require.Contains(t, err.Error(), "input.missing")
	})
	t.Run("both defined admits", func(t *testing.T) {
		in := map[string]interface{}{"present": float64(1), "missing": float64(2)}
		require.NoError(t, refuseUndefinedByTrace(ctx, sourcesPolicies(), in, tracePT, reachedMode))
	})
}

// The same through the flag, so the engine's own admit is part of the claim.
func TestTraceRound6_SameNamedRulesRefusedWithTheFlag(t *testing.T) {
	h := Hardening()
	h.EnforceRegoTraceUndefined = true
	withHardening(t, h)
	forgetStrictCaches(t)
	err := EvaluateRegoPolicyForPredicateType(rawAttestationFor(`{"present":1}`), tracePT, sourcesPolicies())
	require.Error(t, err)
	require.ErrorContains(t, err, "#9820")
}

// Two policies may share a Name. The observer keyed its modules by it, so the
// later module replaced the earlier and the earlier deny was never traced.
func TestTraceRound6_PoliciesSharingANameAreAllTraced(t *testing.T) {
	policies := []RegoPolicy{
		{Name: "same", Module: []byte("package a\ndeny[msg] { input.x == \"bad\"; msg := \"x\" }\n")},
		{Name: "same", Module: []byte("package b\ndeny[msg] { false; msg := \"b\" }\n")},
	}
	err := refuseUndefinedByTrace(context.Background(), policies, map[string]interface{}{}, tracePT, reachedMode)
	require.Error(t, err)
	require.Contains(t, err.Error(), "input.x")
}
