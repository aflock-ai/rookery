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
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/aflock-ai/rookery/attestation/source"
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

// kmsNamedPolicy is a one-step policy whose functionary and publickeys entry
// name the key by the KMS URI ref, embedding pem as that key's material.
func kmsNamedPolicy(ref string, pem []byte) Policy {
	return Policy{
		Expires:    metav1.Time{Time: time.Now().Add(time.Hour)},
		PublicKeys: map[string]PublicKey{ref: {KeyID: ref, Key: pem}},
		Steps: map[string]Step{"build": {
			Name:          "build",
			Attestations:  []Attestation{{Type: chainType}},
			Functionaries: []Functionary{{Type: "publickey", PublicKeyID: ref}},
		}},
	}
}

// kmsNamedVerify runs the cilock verify pipeline end to end: the verifiers come
// from the policy's own publickeys (as cilock builds them), signatures are
// checked by a VerifiedSource, and Policy.Verify matches functionaries.
func kmsNamedVerify(t *testing.T, pol Policy, corpus []source.CollectionEnvelope, seed string) (bool, map[string]StepResult) {
	t.Helper()
	byID, err := pol.PublicKeyVerifiers(nil)
	require.NoError(t, err)
	verifiers := make([]cryptoutil.Verifier, 0, len(byID))
	for _, v := range byID {
		verifiers = append(verifiers, v)
	}
	mem := source.NewMemorySource()
	for _, e := range corpus {
		require.NoError(t, mem.LoadEnvelope(e.Reference, e.Envelope))
	}
	vs := source.NewVerifiedSource(mem, dsse.VerifyWithVerifiers(verifiers...))
	pass, results, err := pol.Verify(context.Background(), WithVerifiedSource(vs), WithSubjectDigests([]string{seed}))
	require.NoError(t, err)
	return pass, results
}

// F21 regression (#12929): verifying a KMS-named key against its embedded PEM
// made the verifier report the PEM's hash as its key ID, so the functionary
// naming the KMS URI never matched and a good build failed policy verify with
// "is not a public key verifier or a x509 verifier". The KMS-named key must
// match its functionary, and must still be checked against the embedded PEM
// only: a policy embedding a different key under the same URI refuses.
func TestKMSNamedEmbeddedKeyFunctionaryMatch(t *testing.T) {
	const ref = "fakekms-f21-functionary:///alias/adobe-provenance-poc"
	var providerBuilt atomic.Int64
	kms.AddProvider("fakekms-f21-functionary://", fakeKMSOptions{}, func(context.Context, *kms.KMSSignerProvider) (cryptoutil.Signer, error) {
		providerBuilt.Add(1)
		return nil, errors.New("verification must not reach the KMS")
	})

	signedBy := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, signedBy, "build-1", "build", chRootB1, nil, map[string]string{"target/app.war": chWAR}),
	}

	t.Run("right PEM passes", func(t *testing.T) {
		pass, results := kmsNamedVerify(t, kmsNamedPolicy(ref, []byte(signedBy.pubPEM)), corpus, chRootB1)
		require.True(t, pass, "a build signed by the KMS key the policy embeds must pass: %v", results["build"].Error())
		require.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]))
	})

	t.Run("wrong PEM under the right KMS URI refuses", func(t *testing.T) {
		other := newInvFixture(t)
		pass, results := kmsNamedVerify(t, kmsNamedPolicy(ref, []byte(other.pubPEM)), corpus, chRootB1)
		require.False(t, pass, "the KMS URI alone must never vouch for a signature the embedded key did not make")
		require.Empty(t, results["build"].Passed)
	})

	require.Zero(t, providerBuilt.Load(), "verification reached for the KMS although the policy embeds the key")
}
