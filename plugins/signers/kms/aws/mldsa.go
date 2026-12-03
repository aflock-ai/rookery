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

package aws

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha3"
	"fmt"
	"io"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	akms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// ML-DSA KMS keys (ML_DSA_44/65/87, #24619) sign with ML_DSA_SHAKE_256, the one
// signing algorithm KMS offers for them (KMS developer guide, "ML-DSA key
// specs"). Sign's MessageType RAW takes at most 4096 bytes and DIGEST is a
// pre-hash, so this signer always sends EXTERNAL_MU: "the 64-byte
// representative μ used in ML-DSA signing as defined in NIST FIPS 204 Section
// 6.2", for which KMS "skips the concatenated hashing of the public key hash
// and the message" (KMS API reference, Sign, MessageType; aws-sdk-go-v2 kms
// v1.51.1 api_op_Sign.go:151-180). The client computes μ, so it alone fixes
// the context: empty. The result is a pure ML-DSA signature over the whole
// message, which cryptoutil.MLDSAVerifier and crypto/mldsa verify with no
// options, whatever the message size.

// mldsaExternalMu is FIPS 204 Algorithm 2 (ML-DSA.Sign) steps 1-2 with the
// empty context, then Algorithm 7 line 6: μ = H(H(pk, 64) || M', 64) with
// M' = 0x00 || len(ctx)=0x00 || M and H = SHAKE256.
func mldsaExternalMu(publicKey, message []byte) []byte {
	mu, _ := mldsaExternalMuReader(publicKey, bytes.NewReader(message))
	return mu
}

// mldsaExternalMuReader computes μ streaming the message, so verification
// needs no copy of it.
func mldsaExternalMuReader(publicKey []byte, message io.Reader) ([]byte, error) {
	tr := sha3.SumSHAKE256(publicKey, 64)
	h := sha3.NewSHAKE256()
	_, _ = h.Write(tr)
	_, _ = h.Write([]byte{0x00, 0x00})
	if _, err := io.Copy(h, message); err != nil {
		return nil, err
	}
	mu := make([]byte, 64)
	_, _ = h.Read(mu)
	return mu, nil
}

// mldsaPublicKeyBytes returns the FIPS 204 encoding of an ML-DSA public key,
// refusing any other key: μ is bound to the exact public key bytes.
func mldsaPublicKeyBytes(pub crypto.PublicKey) ([]byte, error) {
	for _, a := range cryptoutil.Algorithms() {
		if a.Family != cryptoutil.FamilyMLDSA || !a.MatchKey(pub) {
			continue
		}
		if k, ok := pub.(interface{ Bytes() []byte }); ok {
			return k.Bytes(), nil
		}
	}
	return nil, fmt.Errorf("signing algorithm %s needs an ML-DSA public key, got %T", types.SigningAlgorithmSpecMlDsaShake256, pub)
}

func isMLDSA(alg types.SigningAlgorithmSpec) bool {
	return alg == types.SigningAlgorithmSpecMlDsaShake256
}

// signMLDSA has KMS sign μ of message and returns the signature only if it
// verifies as pure ML-DSA over message under the key GetPublicKey returned,
// so a KMS-side change of context or variant fails here, not at a verifier.
func (a *awsClient) signMLDSA(ctx context.Context, message []byte) ([]byte, error) {
	cmk, err := a.getCMK(ctx)
	if err != nil {
		return nil, err
	}
	pk, err := mldsaPublicKeyBytes(cmk.PublicKey)
	if err != nil {
		return nil, err
	}
	out, err := a.client.Sign(ctx, &akms.SignInput{
		KeyId:            &a.keyID,
		Message:          mldsaExternalMu(pk, message),
		MessageType:      types.MessageTypeExternalMu,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return nil, fmt.Errorf("signing with kms: %w", err)
	}
	v, err := cryptoutil.NewVerifier(cmk.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := v.Verify(bytes.NewReader(message), out.Signature); err != nil {
		return nil, fmt.Errorf("aws kms returned an ML-DSA signature that does not verify over the message as pure ML-DSA: %w", err)
	}
	return out.Signature, nil
}

func (a *awsClient) verifyMLDSARemotely(ctx context.Context, cmk *cmk, sig []byte, message io.Reader) error {
	pk, err := mldsaPublicKeyBytes(cmk.PublicKey)
	if err != nil {
		return err
	}
	mu, err := mldsaExternalMuReader(pk, message)
	if err != nil {
		return err
	}
	out, err := a.client.Verify(ctx, &akms.VerifyInput{
		KeyId:            &a.keyID,
		Message:          mu,
		MessageType:      types.MessageTypeExternalMu,
		Signature:        sig,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	return remoteVerifyResult(out, err)
}
