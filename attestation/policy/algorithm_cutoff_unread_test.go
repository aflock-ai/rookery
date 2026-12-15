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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// Any signer past the cutoff whose records could not be read ends the verify
// with no verdict, whether or not the read could have changed it: met without
// it, reachable only with it, unreachable either way, and beside a passing
// collection. Functionaries a and c are live, b is retired and its record
// unread.
func TestAlgorithmCutoffAnyUnreadRecordIsNoVerdict(t *testing.T) {
	f := newCutoffFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	c2 := cryptoutil.NewECDSAVerifier(&key.PublicKey, crypto.SHA384)
	c2ID, err := c2.KeyID()
	require.NoError(t, err)
	a, b, c := f.live, f.retired, c2
	buildType := "https://example.com/build/v1"
	att := attestation.CollectionAttestation{Type: buildType, Attestation: &marshalableAttestor{AttName: "build", AttType: buildType}}
	collection := func(vs ...cryptoutil.Verifier) source.CollectionVerificationResult {
		cvr := cutoffCVR("build", vs[0], att)
		cvr.Verifiers = vs
		s := evidenceseal.StoredOf(f.stored)
		cvr.Stored = &s
		return cvr
	}
	for _, tc := range []struct {
		name        string
		collections []source.CollectionVerificationResult
	}{
		{"threshold met without it", []source.CollectionVerificationResult{collection(a, c, b)}},
		{"threshold reachable only with it", []source.CollectionVerificationResult{collection(a, b)}},
		{"threshold unreachable either way", []source.CollectionVerificationResult{collection(b)}},
		{"a passing collection beside an unreachable unread one", []source.CollectionVerificationResult{collection(a, c), collection(b)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := map[string]Step{"build": {Name: "build", Threshold: 2, Attestations: []Attestation{{Type: buildType}},
				Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.liveID}, {Type: "publickey", PublicKeyID: f.retiredID}, {Type: "publickey", PublicKeyID: c2ID}}}}
			src := &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{"build": tc.collections}}
			p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
			pass, _, err := p.Verify(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:abc"}),
				WithAlgorithmCutoff(AlgorithmCutoff{
					Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
					Pins:   []string{f.pin},
					Records: func(context.Context, string) ([]evidenceseal.Countersignature, error) {
						return nil, errors.New("archivista countersignatures: 503")
					},
					Now: func() time.Time { return f.cutoff.Add(time.Hour) },
				}))
			require.Error(t, err)
			require.False(t, pass)
			require.True(t, NoVerdict(err), "%v", err)
			require.ErrorIs(t, err, ErrCountersignUnread)
		})
	}
}
