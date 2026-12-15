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

package policysig

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

// A policy signer the decision refuses does not count; one refusal that
// reached no verdict ends the check with no verdict even beside a signer the
// decision admitted (#25825).
func TestVerifyPolicySignatureSignerDecision(t *testing.T) {
	signerA, verifierA := createTestKey(t)
	signerB, verifierB := createTestKey(t)
	kidA, err := verifierA.KeyID()
	require.NoError(t, err)
	both, err := dsse.Sign("dummytype", bytes.NewReader([]byte("test payload")), dsse.SignWithSigners(signerA, signerB))
	require.NoError(t, err)
	onlyA := signEnvelope(t, signerA)
	verifiers := []cryptoutil.Verifier{verifierA, verifierB}

	decide := func(refuseA error) func(context.Context, cryptoutil.Verifier) error {
		return func(_ context.Context, v cryptoutil.Verifier) error {
			if kid, _ := v.KeyID(); kid == kidA {
				return refuseA
			}
			return nil
		}
	}
	refused := fmt.Errorf("%w: signer a: retired", policy.ErrAlgorithmRefused)
	unread := fmt.Errorf("%w: %w: signer a: retired", policy.ErrCountersignUnread, policy.ErrAlgorithmRefused)

	for _, tc := range []struct {
		name      string
		env       dsse.Envelope
		refuseA   error
		want      string // "pass", "deny" or "no-verdict"
		noOptions bool
	}{
		{name: "no decision configured", env: onlyA, refuseA: refused, noOptions: true, want: "pass"},
		{name: "admitted", env: onlyA, want: "pass"},
		{name: "the only signer refused", env: onlyA, refuseA: refused, want: "deny"},
		{name: "a refused signer beside an admitted one", env: both, refuseA: refused, want: "pass"},
		{name: "the only signer's records unread", env: onlyA, refuseA: unread, want: "no-verdict"},
		{name: "an unread signer beside an admitted one", env: both, refuseA: unread, want: "no-verdict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []Option{VerifyWithPolicyVerifiers(verifiers)}
			if !tc.noOptions {
				opts = append(opts, VerifyWithPolicySignerDecision(decide(tc.refuseA)))
			}
			err := VerifyPolicySignature(context.Background(), tc.env, NewVerifyPolicySignatureOptions(opts...))
			switch tc.want {
			case "pass":
				require.NoError(t, err)
			case "deny":
				require.ErrorIs(t, err, policy.ErrAlgorithmRefused)
				require.False(t, policy.NoVerdict(err), "%v", err)
			case "no-verdict":
				require.ErrorIs(t, err, policy.ErrAlgorithmRefused)
				require.True(t, policy.NoVerdict(err), "%v", err)
			}
		})
	}
}
