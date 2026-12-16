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

package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"fmt"
	"hash/crc32"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Cloud KMS ML-DSA key versions (#25344). Every version, plain or *_EXTERNAL_MU
// (which Cloud KMS keeps for compatibility and treats the same), takes either
// raw data of at most 64 KiB in AsymmetricSignRequest.data or a 64-byte μ the
// client computes (FIPS 204 Algorithm 7 line 6) in digest.external_mu
// (docs.cloud.google.com/kms/docs/algorithms). The signer always sends μ, so a
// DSSE envelope of any size is one 64-byte request. The result is a pure
// ML-DSA signature over the whole message, which cryptoutil.MLDSAVerifier and
// crypto/mldsa verify with no options, the same signature the AWS signer
// produces (plugins/signers/kms/aws/mldsa.go).
type mldsaKeyVersion struct {
	algorithmID string // the cryptoutil registry id
	params      func() mldsa.Parameters
}

var mldsaKeyVersions = map[kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm]mldsaKeyVersion{
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44:             {"ml-dsa-44", mldsa.MLDSA44},
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65:             {"ml-dsa-65", mldsa.MLDSA65},
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87:             {"ml-dsa-87", mldsa.MLDSA87},
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU: {"ml-dsa-44", mldsa.MLDSA44},
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU: {"ml-dsa-65", mldsa.MLDSA65},
	kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU: {"ml-dsa-87", mldsa.MLDSA87},
}

func isMLDSA(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) bool {
	_, ok := mldsaKeyVersions[alg]
	return ok
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// mldsaVerifier returns the local verifier for an ML-DSA key version, refusing
// a public key of another type or parameter set: the key version's algorithm,
// not the key, decides how its signatures verify.
func mldsaVerifier(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, pub crypto.PublicKey) (cryptoutil.Verifier, error) {
	kv, ok := mldsaKeyVersions[alg]
	if !ok {
		return nil, fmt.Errorf("key version algorithm %s is not ML-DSA", alg)
	}
	v, err := cryptoutil.NewVerifierForAlgorithm(kv.algorithmID, pub)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// mldsaPublicKeyFromResponse decodes a NIST_PQC GetPublicKey response for an
// ML-DSA key version, checking the response is for that algorithm and that its
// CRC32C matches the key bytes.
func mldsaPublicKeyFromResponse(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, pk *kmspb.PublicKey) (*mldsa.PublicKey, error) {
	kv, ok := mldsaKeyVersions[alg]
	if !ok {
		return nil, fmt.Errorf("key version algorithm %s is not ML-DSA", alg)
	}
	if got := pk.GetAlgorithm(); got != alg {
		return nil, fmt.Errorf("public key is for algorithm %s, the key version is %s", got, alg)
	}
	raw := pk.GetPublicKey().GetData()
	if len(raw) == 0 {
		return nil, errors.New("GCP KMS returned no NIST_PQC public key")
	}
	sum := pk.GetPublicKey().GetCrc32CChecksum()
	if sum == nil || int64(crc32.Checksum(raw, castagnoli)) != sum.GetValue() {
		return nil, errors.New("GCP KMS public key corrupted in transit")
	}
	key, err := mldsa.NewPublicKey(kv.params(), raw)
	if err != nil {
		return nil, fmt.Errorf("decoding %s public key: %w", kv.algorithmID, err)
	}
	return key, nil
}

// mldsaExternalMu is FIPS 204 Algorithm 2 (ML-DSA.Sign) steps 1-2 with the
// empty context, then Algorithm 7 line 6: μ = H(H(pk, 64) || 0x00 || 0x00 || M, 64)
// with H = SHAKE256. It matches the AWS signer's μ.
func mldsaExternalMu(publicKey, message []byte) []byte {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(sha3.SumSHAKE256(publicKey, 64))
	_, _ = h.Write([]byte{0x00, 0x00})
	_, _ = h.Write(message)
	mu := make([]byte, 64)
	_, _ = h.Read(mu)
	return mu
}

type asymmetricSignFunc func(context.Context, *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error)

// signMLDSA has Cloud KMS sign message with an ML-DSA key version and returns
// the signature only once it verifies locally as pure ML-DSA over message, so
// a change on the KMS side fails here, not at a verifier.
func signMLDSA(ctx context.Context, sign asymmetricSignFunc, ckv *cryptoKeyVersion, message []byte) ([]byte, error) {
	alg := ckv.CryptoKeyVersion.GetAlgorithm()
	if !isMLDSA(alg) {
		return nil, fmt.Errorf("key version algorithm %s is not ML-DSA", alg)
	}
	pub, ok := ckv.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key version algorithm %s needs an ML-DSA public key, got %T", alg, ckv.PublicKey)
	}
	mu := mldsaExternalMu(pub.Bytes(), message)
	resp, err := sign(ctx, &kmspb.AsymmetricSignRequest{
		Name:         ckv.CryptoKeyVersion.GetName(),
		Digest:       &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu}},
		DigestCrc32C: wrapperspb.Int64(int64(crc32.Checksum(mu, castagnoli))),
	})
	if err != nil {
		return nil, fmt.Errorf("calling GCP AsymmetricSign: %w", err)
	}
	if !resp.GetVerifiedDigestCrc32C() {
		return nil, errors.New("AsymmetricSign: request corrupted in-transit")
	}
	sig := resp.GetSignature()
	if resp.GetSignatureCrc32C() == nil || int64(crc32.Checksum(sig, castagnoli)) != resp.GetSignatureCrc32C().GetValue() {
		return nil, errors.New("AsymmetricSign: response corrupted in-transit")
	}
	if ckv.Verifier == nil {
		return nil, errors.New("ML-DSA key version has no verifier")
	}
	if err := ckv.Verifier.Verify(bytes.NewReader(message), sig); err != nil {
		return nil, fmt.Errorf("GCP KMS returned an ML-DSA signature that does not verify over the message as pure ML-DSA: %w", err)
	}
	return sig, nil
}

func (g *gcpClient) asymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	return g.client.AsymmetricSign(ctx, req)
}
