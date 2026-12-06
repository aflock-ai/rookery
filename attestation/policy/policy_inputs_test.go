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

	"github.com/stretchr/testify/require"
)

// Facts the model takes as given and Go has to establish itself.
func TestPolicyInputsGoSideFacts(t *testing.T) {
	now := time.Unix(1000, 0)
	cc := ChangeContext{Head: "h", Tree: "t", Base: "b", Lineage: []string{"c1"}, Pusher: "agent", PusherOwner: "owner", Now: now}
	waiver := StepWaiver{Functionaries: []Functionary{peFunctionary(peSigner{ID: 1, Person: true})}, MaxTTL: "1h"}
	exc := VerifiedException{Step: "review", Head: "h", Tree: "t", Base: "b", Signer: InputSigner{ID: "1", Person: true},
		SignedAt: now.Add(-time.Minute), Expires: now.Add(time.Hour)}
	require.True(t, exceptionValid(cc, waiver, exc, peMatch))

	// A maxTtl the parser refused at decode, or one built in code, waives nothing.
	for _, ttl := range []string{"", "1d", "0s", "-1h"} {
		w := waiver
		w.MaxTTL = ttl
		require.False(t, exceptionValid(cc, w, exc, peMatch), ttl)
	}

	// "self" is the pushing agent only: a person with the agent's id is not it.
	p := Policy{Additions: map[string]AdditionClass{"review": {Requesters: []string{RequesterSelf}}}}
	require.True(t, additionValid(p, cc, VerifiedAddition{Class: "review", Commit: "c1", Signer: InputSigner{ID: "agent"}}, peMatch))
	require.False(t, additionValid(p, cc, VerifiedAddition{Class: "review", Commit: "c1", Signer: InputSigner{ID: "agent", Person: true}}, peMatch))
	// A class the menu does not list is inert.
	require.False(t, additionValid(p, cc, VerifiedAddition{Class: "other", Commit: "c1", Signer: InputSigner{ID: "agent"}}, peMatch))
	// Requested classes are listed once, sorted.
	adds := []VerifiedAddition{{Class: "review", Commit: "c1", Signer: InputSigner{ID: "agent"}},
		{Class: "review", Commit: "c1", Signer: InputSigner{ID: "agent"}}}
	require.Equal(t, []string{"review"}, requestedClasses(p, cc, adds, peMatch))

	// A step with no functionaries needs no person; one pinned below aal2 is a machine step.
	require.False(t, stepNeedsPerson(Step{}))
	require.False(t, stepNeedsPerson(Step{Functionaries: []Functionary{{CertConstraint: CertConstraint{MinAssuranceLevel: "aal1"}}}}))
	require.True(t, stepNeedsPerson(Step{Functionaries: []Functionary{peFunctionary(peSigner{ID: 1, Person: true})}}))

	// A separate waiver with no known owner of the pushing agent waives
	// nothing: the unknown owner could be the signer.
	sep := waiver
	sep.Separate = true
	unknownOwner := cc
	unknownOwner.PusherOwner = ""
	require.True(t, exceptionValid(cc, sep, exc, peMatch))
	require.False(t, exceptionValid(unknownOwner, sep, exc, peMatch))
}
