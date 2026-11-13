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
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStrictDeny_PredicateTypeGate: the missing-field check evaluates with
// the data the real evaluation has. Before, the probe ran with no store, so
// data.rookery.predicateType was undefined there, the probe body never got
// past it, and a deny gated on the predicate type admitted an attestation
// that does not carry the field the deny reads.
func TestStrictDeny_PredicateTypeGate(t *testing.T) {
	const pt = "https://example.com/strict/v1"
	gated := "package p\ndeny[msg] { data.rookery.predicateType == \"" + pt + "\"; input.reftype != \"tag\"; msg := \"not a tag\" }\n"
	eval := func(att *lintAttestor, predicateType string) error {
		return EvaluateRegoPolicyForPredicateType(att, predicateType, []RegoPolicy{{Name: "m", Module: []byte(gated)}})
	}

	forgetStrictCaches(t)
	// The gate holds and the field is missing: the deny cannot fire, refuse.
	requireRefusal(t, eval(&lintAttestor{}, pt), "input.reftype")
	// The gate holds and the field is present: the deny decides.
	require.NoError(t, eval(&lintAttestor{Reftype: "tag"}, pt))
	requireDenied(t, eval(&lintAttestor{Reftype: "branch"}, pt))

	// Another predicate type: the deny's gate is false, so the real
	// evaluation admits whatever the input holds and the read of
	// input.reftype never happens. The probe stops at the same gate, so this
	// is an admit, not a missing-field refusal.
	require.NoError(t, eval(&lintAttestor{}, "https://example.com/other/v1"))
	require.NoError(t, eval(&lintAttestor{Reftype: "branch"}, "https://example.com/other/v1"))
}
