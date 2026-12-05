// jade:ring local

// Copyright 2026 The Witness Contributors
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

package dsse

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/require"
)

// A CERT SIGNATURE THAT NEVER REACHED A TRUSTED TIME MUST BE REPORTED (#25010).
// With timestamp verifiers configured, a certificate-based signature is only
// checked once one of its RFC 3161 timestamps verifies. When none does (the
// signature carries no timestamp, or only ones from a TSA the caller does not
// trust), Verify used to record nothing for it. A trust pool that also holds an
// unrelated raw key then reported that key's mismatch as the only cause: prod
// logged 7,746 FAILED verdicts in 72h, every one naming the tenant's one RSA
// key ("crypto/rsa: verification error"), though the envelopes were signed by
// platform Fulcio leaves the RSA key never signed anything for.
func TestVerify_CertSignatureWithoutVerifiedTimestamp_IsReported(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	root, leaf, leafPriv := failClosedCertChain(t, now.Add(-2*time.Hour), time.Hour)

	signer, err := cryptoutil.NewSigner(leafPriv, cryptoutil.SignWithCertificate(leaf))
	require.NoError(t, err)

	// The tenant's unrelated raw key: it holds no part of this envelope.
	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	otherKey := cryptoutil.NewRSAVerifier(&otherPriv.PublicKey, crypto.SHA256)
	otherKID, err := otherKey.KeyID()
	require.NoError(t, err)

	trusted := timestamp.FakeTimestamper{T: now}
	untrusted := timestamp.FakeTimestamper{T: now.Add(-time.Minute)}

	cases := []struct {
		name        string
		stampers    []timestamp.Timestamper
		wantStamps  int
		wantMessage string
	}{
		{"no timestamp at all", nil, 0, "carries no RFC3161 timestamp"},
		{"a timestamp from an untrusted TSA", []timestamp.Timestamper{untrusted}, 1, "none of its 1 RFC3161 timestamp(s) verifies"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, err := Sign("test", bytes.NewReader([]byte("payload")),
				SignWithSigners(signer), SignWithTimestampers(c.stampers...))
			require.NoError(t, err)

			_, err = env.Verify(
				VerifyWithRoots(root),
				VerifyWithTimestampVerifiers(trusted),
				VerifyWithVerifiers(otherKey),
			)
			var noSigs ErrNoMatchingSigs
			require.True(t, errors.As(err, &noSigs), "want ErrNoMatchingSigs, got %T: %v", err, err)

			var noStamp ErrNoVerifiedTimestamp
			at := -1
			for i, v := range noSigs.Verifiers {
				if errors.As(v.Error, &noStamp) {
					at = i
					break
				}
			}
			require.GreaterOrEqual(t, at, 0, "the certificate signature must be reported, got: %v", err)
			require.Equal(t, c.wantStamps, noStamp.Timestamps)
			require.Zero(t, at, "the signature's own failure must come before an unrelated key's, so a reader of the first entry sees it")
			xv, ok := noSigs.Verifiers[at].Verifier.(*cryptoutil.X509Verifier)
			require.True(t, ok, "the entry must name the signing certificate, got %T", noSigs.Verifiers[at].Verifier)
			require.Equal(t, leaf.Raw, xv.Certificate().Raw)

			msg := err.Error()
			require.Contains(t, msg, c.wantMessage)
			require.Contains(t, msg, otherKID, "the unrelated key's mismatch is still listed")
		})
	}
}

// A RAW KEY TRIED ON ANOTHER KEY'S SIGNATURE MUST SAY SO (#25010). Verify
// tries every raw verifier on every signature, because a signature's key id is
// only a hint. When the signature names a different key, the bare mismatch
// ("crypto/rsa: verification error") reads as a trusted key whose signatures
// stopped verifying. 28% of a 400-envelope prod sample were raw-key envelopes
// signed by keys the pool did not hold, each reported that way.
func TestVerify_RawKeyTriedOnAnotherKeysSignature_NamesTheSigningKey(t *testing.T) {
	signerPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(signerPriv)
	require.NoError(t, err)
	signerKID, err := signer.KeyID()
	require.NoError(t, err)

	poolPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	poolKey := cryptoutil.NewRSAVerifier(&poolPriv.PublicKey, crypto.SHA256)

	env, err := Sign("test", bytes.NewReader([]byte("payload")), SignWithSigners(signer))
	require.NoError(t, err)

	_, err = env.Verify(VerifyWithVerifiers(poolKey))
	var noSigs ErrNoMatchingSigs
	require.True(t, errors.As(err, &noSigs), "want ErrNoMatchingSigs, got %T: %v", err, err)
	require.Len(t, noSigs.Verifiers, 1)
	var other ErrSignatureByOtherKey
	require.True(t, errors.As(noSigs.Verifiers[0].Error, &other), "got %T: %v", noSigs.Verifiers[0].Error, noSigs.Verifiers[0].Error)
	require.Equal(t, signerKID, other.SignatureKeyID)
	require.ErrorIs(t, noSigs.Verifiers[0].Error, rsa.ErrVerification, "the verifier's own error stays reachable")
	require.Contains(t, err.Error(), "signature names key "+signerKID)

	// Control: the pool key's own signature, tampered. The key id matches, so
	// this is a signature that does not verify, and must not be reported as
	// another key's. A signature with no key id gets no claim either.
	own, err := cryptoutil.NewSigner(poolPriv)
	require.NoError(t, err)
	for name, mutate := range map[string]func(*Signature){
		"own key id": func(*Signature) {},
		"no key id":  func(s *Signature) { s.KeyID = "" },
	} {
		tampered, err := Sign("test", bytes.NewReader([]byte("payload")), SignWithSigners(own))
		require.NoError(t, err)
		tampered.Signatures[0].Signature[0] ^= 0xff
		mutate(&tampered.Signatures[0])
		_, err = tampered.Verify(VerifyWithVerifiers(poolKey))
		require.True(t, errors.As(err, &noSigs), name)
		require.Len(t, noSigs.Verifiers, 1, name)
		require.False(t, errors.As(noSigs.Verifiers[0].Error, &other), "%s: got %v", name, noSigs.Verifiers[0].Error)
	}
}
