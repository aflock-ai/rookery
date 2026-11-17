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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cilock verify signs a VSA on failure too, so a validly signed child VSA can
// say FAILED. A parent that consumes it as an external with no Rego must not
// count that envelope as a pass.
func TestExternalVSAFailedChildRefusedWithoutRego(t *testing.T) {
	verifier, keyID := newECDSAVerifier(t)
	envelope := mkExternalEnvelope(t, vsaPredicateType, failingVSAPredicate, verifier)

	p := Policy{
		Expires: futureExpiry(),
		ExternalAttestations: map[string]ExternalAttestation{
			"child": {
				Name:          "child",
				PredicateType: vsaPredicateType,
				Required:      true,
				Functionaries: []Functionary{{PublicKeyID: keyID}},
			},
		},
	}
	ms := &stepAwareVerifiedSource{
		byPredicate: map[string][]source.StatementEnvelope{vsaPredicateType: {envelope}},
	}

	pass, _, extResults, err := p.VerifyWithExternals(context.Background(),
		WithVerifiedSource(ms),
		WithSubjectDigests([]string{"sha256:artifact"}),
	)
	assert.False(t, pass, "a signed FAILED child VSA admitted the parent")
	var rejErr ErrExternalAttestationRejected
	require.ErrorAs(t, err, &rejErr)
	require.Len(t, rejErr.Rejections, 1)
	assert.Contains(t, rejErr.Rejections[0].Error(), "FAILED")
	assert.Empty(t, extResults["child"].Passed)
}

// The same holds for the Pushgate verdict predicate and for a verdict that is
// absent: only PASSED passes by default.
func TestExternalVSANonPassedVerdictsRefused(t *testing.T) {
	for _, tc := range []struct {
		name, predicateType, predicate string
	}{
		{"pushgate FAILED", "https://pushgate.dev/verification_summary/v0.5", `{"verificationResult":"FAILED"}`},
		{"slsa lower-case passed", vsaPredicateType, `{"verificationResult":"passed"}`},
		{"slsa absent", vsaPredicateType, `{"verifier":{"id":"x"}}`},
		{"slsa null", vsaPredicateType, `{"verificationResult":null}`},
		{"slsa not a string", vsaPredicateType, `{"verificationResult":["PASSED"]}`},
		// encoding/json folds case on struct fields, so a struct decode read
		// the second key; the exact key says FAILED.
		{"case-variant duplicate key", vsaPredicateType, `{"verificationResult":"FAILED","VerificationResult":"PASSED"}`},
		{"case-variant key only", vsaPredicateType, `{"VerificationResult":"PASSED"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, keyID := newECDSAVerifier(t)
			envelope := mkExternalEnvelope(t, tc.predicateType, []byte(tc.predicate), verifier)
			p := Policy{
				Expires: futureExpiry(),
				ExternalAttestations: map[string]ExternalAttestation{
					"child": {Name: "child", PredicateType: tc.predicateType, Required: true, Functionaries: []Functionary{{PublicKeyID: keyID}}},
				},
			}
			ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{tc.predicateType: {envelope}}}
			pass, _, _, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"}))
			assert.False(t, pass)
			var rejErr ErrExternalAttestationRejected
			require.ErrorAs(t, err, &rejErr)
		})
	}
}

// The nested readers use exact keys too: a case-variant duplicate cannot bind
// a VSA to another child policy or move its signed time.
func TestVSANestedFieldsReadExactKeys(t *testing.T) {
	payload := []byte(`{"predicate":{"policy":{"digest":{"sha256":"aaa","SHA256":"bbb"}},"timeVerified":"2026-01-01T00:00:00Z","TimeVerified":"2030-01-01T00:00:00Z"}}`)
	assert.Equal(t, "aaa", vsaPolicyDigest(payload))
	tv, err := vsaTimeVerified(payload)
	require.NoError(t, err)
	assert.Equal(t, 2026, tv.Year())

	assert.Empty(t, vsaPolicyDigest([]byte(`{"Predicate":{"policy":{"digest":{"sha256":"aaa"}}}}`)))
	_, err = vsaTimeVerified([]byte(`{"predicate":{"TimeVerified":"2026-01-01T00:00:00Z"}}`))
	require.ErrorContains(t, err, "predicate.timeVerified")
}

// admitFailedVerdicts hands the FAILED verdict to the external's own Rego,
// which then decides: one that admits it passes, the stock PASSED-only one
// still denies.
func TestExternalVSAAdmitFailedVerdictsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		rego []RegoPolicy
		want bool
	}{
		{"no rego admits", nil, true},
		{"accepting rego admits", []RegoPolicy{{Name: "accept.rego", Module: regoAccept}}, true},
		{"passed-only rego denies", []RegoPolicy{{Name: "vsa.rego", Module: regoVsaPassedOnly}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, keyID := newECDSAVerifier(t)
			envelope := mkExternalEnvelope(t, vsaPredicateType, failingVSAPredicate, verifier)
			p := Policy{
				Expires: futureExpiry(),
				ExternalAttestations: map[string]ExternalAttestation{
					"child": {
						Name: "child", PredicateType: vsaPredicateType, Required: true,
						Functionaries:       []Functionary{{PublicKeyID: keyID}},
						RegoPolicies:        tc.rego,
						AdmitFailedVerdicts: true,
					},
				},
			}
			ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{vsaPredicateType: {envelope}}}
			pass, _, _, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"}))
			assert.Equal(t, tc.want, pass)
			if tc.want {
				require.NoError(t, err)
			}
		})
	}
}

// Nested externals (childPolicyDigest): with no Rego, a newer FAILED child VSA
// counted as a pass, so the latest decided "passed". It must decide failed.
func TestExternalVSANestedLatestFailedDecides(t *testing.T) {
	verifier, keyID := newECDSAVerifier(t)
	digest := strings.Repeat("c", 64)
	now := time.Now().UTC().Truncate(time.Second)
	vsa := func(result string, at time.Time) source.StatementEnvelope {
		pred := fmt.Sprintf(`{"verifier":{"id":"aflock"},"timeVerified":%q,"policy":{"uri":"https://aflock.ai/policy/v0.1","digest":{"sha256":%q}},"inputAttestations":[],"verificationResult":%q}`,
			at.Format(time.RFC3339), digest, result)
		env := mkExternalEnvelope(t, vsaPredicateType, []byte(pred), verifier)
		env.Reference = result
		env.VerifiedTimestampsByKeyID = map[string][]time.Time{keyID: {at}}
		return env
	}
	p := Policy{
		Expires: futureExpiry(),
		ExternalAttestations: map[string]ExternalAttestation{
			"child": {
				Name: "child", PredicateType: vsaPredicateType, Required: true,
				Functionaries:     []Functionary{{PublicKeyID: keyID}},
				ChildPolicyDigest: digest,
			},
		},
	}
	ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{vsaPredicateType: {
		vsa("PASSED", now.Add(-2*time.Minute)),
		vsa("FAILED", now.Add(-time.Minute)),
	}}}
	pass, _, extResults, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"}))
	assert.False(t, pass, "the newer FAILED child VSA did not decide")
	require.Error(t, err)
	assert.Empty(t, extResults["child"].Passed)
}
