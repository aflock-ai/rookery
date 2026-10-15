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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/stretchr/testify/require"
)

// A KMS whose Verify API refuses every call, as AWS does for a signer role
// granted only Sign, GetPublicKey and DescribeKey.
type refusingKMSVerifier struct{ calls *atomic.Int64 }

func (v refusingKMSVerifier) KeyID() (string, error) { return "fakekms-remote", nil }
func (v refusingKMSVerifier) Bytes() ([]byte, error) { return nil, nil }
func (v refusingKMSVerifier) Verify(io.Reader, []byte) error {
	v.calls.Add(1)
	return errors.New("AccessDeniedException: not authorized to perform kms:Verify")
}

type refusingKMSSigner struct{ calls *atomic.Int64 }

func (s refusingKMSSigner) KeyID() (string, error)         { return "fakekms-remote", nil }
func (s refusingKMSSigner) Sign(io.Reader) ([]byte, error) { return nil, errors.New("not used") }
func (s refusingKMSSigner) Verifier() (cryptoutil.Verifier, error) {
	return refusingKMSVerifier(s), nil
}

type fakeKMSOptions struct{}

func (fakeKMSOptions) Init() []registry.Configurer { return nil }
func (fakeKMSOptions) ProviderName() string        { return "fakekms-verify-test" }

// A policy whose functionary key ID is a KMS URI and which embeds that key's
// PEM verified every signature through the KMS Verify API whenever a KMS
// provider could be built, which `cilock verify --signer-kms-ref` (needed to
// sign the VSA) makes possible. A least-privilege signer role then failed a
// good build (Adobe POC finding F21). The embedded key is the policy's trust
// anchor, signed with the policy: verification must use it offline and never
// call the KMS.
func TestPublicKeyVerifiersUseEmbeddedKeyOverKMS(t *testing.T) {
	const ref = "fakekms-verify-test:///alias/provenance"
	var providerBuilt, remoteVerifies atomic.Int64
	kms.AddProvider("fakekms-verify-test://", fakeKMSOptions{}, func(context.Context, *kms.KMSSignerProvider) (cryptoutil.Signer, error) {
		providerBuilt.Add(1)
		return refusingKMSSigner{calls: &remoteVerifies}, nil
	})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(key, cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	pem, err := verifier.Bytes()
	require.NoError(t, err)

	p := Policy{PublicKeys: map[string]PublicKey{ref: {KeyID: ref, Key: pem}}}
	verifiers, err := p.PublicKeyVerifiers(nil)
	require.NoError(t, err)
	got, ok := verifiers[ref]
	require.True(t, ok, "the verifier must stay keyed by the KMS URI the functionaries name")

	body := []byte("a collection signed by the KMS key")
	sig, err := signer.Sign(bytes.NewReader(body))
	require.NoError(t, err)
	require.NoError(t, got.Verify(bytes.NewReader(body), sig), "a good signature must verify against the embedded key")
	require.Error(t, got.Verify(bytes.NewReader([]byte("tampered")), sig))
	require.Zero(t, remoteVerifies.Load(), "verification called the KMS Verify API")
	require.Zero(t, providerBuilt.Load(), "verification reached for the KMS although the policy embeds the key")

	// With no embedded key, the KMS is still the only source of the key.
	p = Policy{PublicKeys: map[string]PublicKey{ref: {KeyID: ref}}}
	verifiers, err = p.PublicKeyVerifiers(nil)
	require.NoError(t, err)
	require.Error(t, verifiers[ref].Verify(bytes.NewReader(body), sig))
	require.Equal(t, int64(1), remoteVerifies.Load())
}
