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
	"time"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// Decide turns a real Verify into the verdict Needs you shows.
func TestDecideReadsAVerification(t *testing.T) {
	key, w := newHsecKey(t), newSignerWorld(t)
	pol := piPolicy(t, key, w, func(doc map[string]any) {
		decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "person-review"}
		decStep(doc, "secrets")["functionaries"] = []any{piPerson("alice@example.com")}
		decStep(doc, "secrets")["waiver"] = map[string]any{
			"functionaries": []any{piPerson("carol@example.com")}, "maxTtl": "24h"}
		doc["additions"] = map[string]any{"person-review": map[string]any{"requesters": []any{"self"}}}
	})
	pusher := w.leaf(t, nil, piPusher, "")
	carol := w.leaf(t, []string{"carol@example.com"}, "", "aal2")
	complete := ClassScope{Classes: []string{}}
	incomplete := ClassScope{Classes: []string{}, Incomplete: true}

	decision := func(scope ClassScope, envs ...source.StatementEnvelope) Decision {
		t.Helper()
		ok, results, err := piVerify(t, key, pol, envs, WithClassScope(scope), WithChange(piChange()))
		require.NoError(t, err)
		return pol.Decide(ok, results, nil, &scope)
	}

	require.Equal(t, Decision{Verdict: VerdictAllow, Steps: []string{}}, decision(complete))
	// The pusher asks for a person review: held on the person step.
	require.Equal(t, Decision{Verdict: VerdictHeld, Steps: []string{"secrets"}}, decision(complete, piAddition(t, pusher)))
	// The same on a change whose file list is incomplete: refused, no person asked.
	require.Equal(t, Decision{Verdict: VerdictRefusedIncomplete, Steps: []string{}}, decision(incomplete, piAddition(t, pusher)))
	// A person the waiver names lets it through.
	require.Equal(t, Decision{Verdict: VerdictAllow, Steps: []string{}},
		decision(complete, piAddition(t, pusher), piException(t, hsecC, carol, piNow.Add(-time.Minute))))

	// A machine step missing is refused, naming it, even with a person step held.
	_, results, err := piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, pusher)},
		WithClassScope(complete), WithChange(piChange()))
	require.NoError(t, err)
	build := results["build"]
	build.Passed = nil
	results["build"] = build
	require.Equal(t, Decision{Verdict: VerdictRefusedMissing, Steps: []string{"build"}}, pol.Decide(false, results, nil, &complete))

	// Every step satisfied but Verify refused, as a failed external makes it:
	// never allowed.
	ok, results, err := piVerify(t, key, pol, nil, WithClassScope(complete), WithChange(piChange()))
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, Decision{Verdict: VerdictAllow, Steps: []string{}}, pol.Decide(ok, results, nil, &complete))
	require.Equal(t, Decision{Verdict: VerdictRefusedMissing, Steps: []string{}}, pol.Decide(false, results, nil, &complete))

	// A failed external with a person step held: refused, naming the
	// external, since no person can supply it.
	_, results, err = piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, pusher)},
		WithClassScope(complete), WithChange(piChange()))
	require.NoError(t, err)
	require.Equal(t, Decision{Verdict: VerdictHeld, Steps: []string{"secrets"}}, pol.Decide(false, results, nil, &complete))
	failedExt := map[string]ExternalResult{"slsa": {Name: "slsa"}}
	require.Equal(t, Decision{Verdict: VerdictRefusedMissing, Steps: []string{"slsa"}},
		pol.Decide(false, results, failedExt, &complete))
	// And with a machine step missing too, both are named.
	results["build"] = StepResult{Step: "build"}
	require.Equal(t, Decision{Verdict: VerdictRefusedMissing, Steps: []string{"build", "slsa"}},
		pol.Decide(false, results, failedExt, &complete))
}
