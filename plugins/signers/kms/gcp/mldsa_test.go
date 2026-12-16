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

//go:build go1.27

package gcp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"hash/crc32"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func checksum(b []byte) *wrapperspb.Int64Value {
	return wrapperspb.Int64(int64(crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))))
}

// fakeMLDSAKMS signs the way the Cloud KMS docs say every ML-DSA key version
// (plain and *_EXTERNAL_MU alike) signs: raw data of at most 64 KiB in data,
// signed as a pure ML-DSA message, or a 64-byte mu in digest.external_mu, never
// both (docs.cloud.google.com/kms/docs/algorithms, create-validate-signatures).
type fakeMLDSAKMS struct {
	sk       *mldsa.PrivateKey
	alg      kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	reqs     []*kmspb.AsymmetricSignRequest
	tamper   func(*kmspb.AsymmetricSignResponse)
	signWith []byte // when set, signed as mu instead of the request's input
}

func (f *fakeMLDSAKMS) sign(_ context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	f.reqs = append(f.reqs, req)
	mu := req.GetDigest().GetExternalMu()
	data := req.GetData()
	var input []byte
	var opts crypto.SignerOpts
	switch {
	case len(data) > 0 && req.GetDigest() != nil:
		return nil, errors.New("InvalidArgument: data and digest are mutually exclusive")
	case req.GetDigest() != nil:
		if len(mu) != 64 {
			return nil, errors.New("InvalidArgument: ML-DSA takes a 64-byte external_mu digest only")
		}
		input, opts = mu, crypto.MLDSAMu
	case len(data) > 64<<10:
		return nil, errors.New("InvalidArgument: data larger than 64 KiB")
	default:
		input = data
	}
	if f.signWith != nil {
		input, opts = f.signWith, crypto.MLDSAMu
	}
	sig, err := f.sk.Sign(rand.Reader, input, opts)
	if err != nil {
		return nil, err
	}
	resp := &kmspb.AsymmetricSignResponse{
		Name:                 req.GetName(),
		Signature:            sig,
		SignatureCrc32C:      checksum(sig),
		VerifiedDataCrc32C:   req.GetDataCrc32C() != nil && req.GetDataCrc32C().GetValue() == checksum(data).GetValue(),
		VerifiedDigestCrc32C: req.GetDigestCrc32C() != nil && req.GetDigestCrc32C().GetValue() == checksum(mu).GetValue(),
	}
	if f.tamper != nil {
		f.tamper(resp)
	}
	return resp, nil
}

func newMLDSAKeyVersion(t *testing.T, alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (*cryptoKeyVersion, *fakeMLDSAKMS) {
	t.Helper()
	kv := mldsaKeyVersions[alg]
	sk, err := mldsa.GenerateKey(kv.params())
	if err != nil {
		t.Skipf("ML-DSA unavailable: %v", err)
	}
	pk := &kmspb.PublicKey{
		Algorithm: alg,
		PublicKey: &kmspb.ChecksummedData{Data: sk.PublicKey().Bytes(), Crc32CChecksum: checksum(sk.PublicKey().Bytes())},
	}
	pub, err := mldsaPublicKeyFromResponse(alg, pk)
	require.NoError(t, err)
	h, v, err := keyVersionVerifier(alg, pub)
	require.NoError(t, err)
	assert.Zero(t, h, "ML-DSA signs the message, not a digest")
	ckv := &cryptoKeyVersion{
		CryptoKeyVersion: &kmspb.CryptoKeyVersion{Name: "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", Algorithm: alg},
		PublicKey:        pub,
		Verifier:         v,
	}
	return ckv, &fakeMLDSAKMS{sk: sk, alg: alg}
}

func TestSignMLDSAEveryKeyVersion(t *testing.T) {
	for alg, kv := range mldsaKeyVersions {
		t.Run(alg.String(), func(t *testing.T) {
			ckv, f := newMLDSAKeyVersion(t, alg)
			for _, msg := range [][]byte{[]byte("small"), bytes.Repeat([]byte("dsse pae "), 12000)} {
				sig, err := signMLDSA(context.Background(), f.sign, ckv, msg)
				require.NoError(t, err)
				assert.Len(t, sig, kv.params().SignatureSize())
				require.NoError(t, mldsa.Verify(f.sk.PublicKey(), msg, sig, nil), "pure ML-DSA, empty context")
				require.NoError(t, ckv.Verifier.Verify(bytes.NewReader(msg), sig))
				assert.Error(t, ckv.Verifier.Verify(bytes.NewReader(append([]byte("x"), msg...)), sig))

				// Every version is sent mu in digest.external_mu, so a message of
				// any size (the second is past data's 64 KiB cap) is one request.
				req := f.reqs[len(f.reqs)-1]
				assert.Empty(t, req.GetData(), "ML-DSA sends mu, never the message")
				assert.Nil(t, req.GetDataCrc32C())
				assert.Equal(t, ckv.CryptoKeyVersion.GetName(), req.GetName())
				assert.Equal(t, mldsaExternalMu(f.sk.PublicKey().Bytes(), msg), req.GetDigest().GetExternalMu())
				assert.Equal(t, checksum(req.GetDigest().GetExternalMu()).GetValue(), req.GetDigestCrc32C().GetValue())
			}
		})
	}
}

func TestSignMLDSARefusesBadResponses(t *testing.T) {
	alg := kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU
	msg := []byte("message")
	cases := map[string]func(*fakeMLDSAKMS){
		"request checksum not verified": func(f *fakeMLDSAKMS) {
			f.tamper = func(r *kmspb.AsymmetricSignResponse) { r.VerifiedDigestCrc32C = false }
		},
		"signature checksum missing": func(f *fakeMLDSAKMS) { f.tamper = func(r *kmspb.AsymmetricSignResponse) { r.SignatureCrc32C = nil } },
		"signature checksum wrong": func(f *fakeMLDSAKMS) {
			f.tamper = func(r *kmspb.AsymmetricSignResponse) { r.SignatureCrc32C = wrapperspb.Int64(1) }
		},
		"signature over another message": func(f *fakeMLDSAKMS) { f.signWith = mldsaExternalMu(f.sk.PublicKey().Bytes(), []byte("other")) },
		"signature under a non-empty context": func(f *fakeMLDSAKMS) {
			f.tamper = func(r *kmspb.AsymmetricSignResponse) {
				sig, err := f.sk.Sign(rand.Reader, msg, &mldsa.Options{Context: "x"})
				require.NoError(t, err)
				r.Signature, r.SignatureCrc32C = sig, checksum(sig)
			}
		},
		"mu signed as a message": func(f *fakeMLDSAKMS) {
			f.tamper = func(r *kmspb.AsymmetricSignResponse) {
				sig, err := f.sk.Sign(rand.Reader, mldsaExternalMu(f.sk.PublicKey().Bytes(), msg), nil)
				require.NoError(t, err)
				r.Signature, r.SignatureCrc32C = sig, checksum(sig)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			ckv, f := newMLDSAKeyVersion(t, alg)
			setup(f)
			sig, err := signMLDSA(context.Background(), f.sign, ckv, msg)
			assert.Error(t, err)
			assert.Nil(t, sig)
		})
	}

	t.Run("kms error", func(t *testing.T) {
		ckv, _ := newMLDSAKeyVersion(t, alg)
		_, err := signMLDSA(context.Background(), func(context.Context, *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
			return nil, errors.New("boom")
		}, ckv, msg)
		assert.ErrorContains(t, err, "boom")
	})
}

// signMLDSA refuses before calling KMS when the key version is not ML-DSA or
// its public key is not an ML-DSA key.
func TestSignMLDSARefusesWithoutCallingKMS(t *testing.T) {
	ckv, _ := newMLDSAKeyVersion(t, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	called := false
	sign := func(context.Context, *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
		called = true
		return nil, errors.New("must not be called")
	}

	notMLDSA := *ckv
	notMLDSA.CryptoKeyVersion = &kmspb.CryptoKeyVersion{Name: ckv.CryptoKeyVersion.GetName(), Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}
	wrongKey := *ckv
	wrongKey.PublicKey = &ec.PublicKey
	for name, c := range map[string]*cryptoKeyVersion{"ecdsa key version": &notMLDSA, "ecdsa public key": &wrongKey} {
		sig, err := signMLDSA(context.Background(), sign, c, []byte("m"))
		assert.Error(t, err, name)
		assert.Nil(t, sig, name)
	}
	assert.False(t, called, "KMS was asked to sign")
}

func TestMLDSAPublicKeyFromResponseRefuses(t *testing.T) {
	alg := kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skipf("ML-DSA unavailable: %v", err)
	}
	raw := sk.PublicKey().Bytes()
	cases := map[string]*kmspb.PublicKey{
		"no key":         {Algorithm: alg},
		"no checksum":    {Algorithm: alg, PublicKey: &kmspb.ChecksummedData{Data: raw}},
		"wrong checksum": {Algorithm: alg, PublicKey: &kmspb.ChecksummedData{Data: raw, Crc32CChecksum: wrapperspb.Int64(1)}},
		"other algorithm": {Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
			PublicKey: &kmspb.ChecksummedData{Data: raw, Crc32CChecksum: checksum(raw)}},
		"wrong length": {Algorithm: alg, PublicKey: &kmspb.ChecksummedData{Data: raw[:100], Crc32CChecksum: checksum(raw[:100])}},
	}
	for name, pk := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := mldsaPublicKeyFromResponse(alg, pk)
			assert.Error(t, err)
		})
	}

	got, err := mldsaPublicKeyFromResponse(alg, &kmspb.PublicKey{Algorithm: alg, PublicKey: &kmspb.ChecksummedData{Data: raw, Crc32CChecksum: checksum(raw)}})
	require.NoError(t, err)
	assert.True(t, sk.PublicKey().Equal(got))
}

// The key version's algorithm decides the verifier: an ML-DSA version refuses
// a key of another parameter set or type, and asks GCP for NIST_PQC bytes.
func TestMLDSAKeyVersionVerifierAndPublicKeyRequest(t *testing.T) {
	sk44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Skipf("ML-DSA unavailable: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	_, _, err = keyVersionVerifier(kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, sk44.PublicKey())
	assert.Error(t, err, "ML-DSA-44 key under an ML-DSA-65 version")
	_, _, err = keyVersionVerifier(kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, &ec.PublicKey)
	assert.Error(t, err, "ECDSA key under an ML-DSA version")
	_, _, err = keyVersionVerifier(kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, sk44.PublicKey())
	assert.NoError(t, err)

	for alg := range mldsaKeyVersions {
		assert.Equal(t, kmspb.PublicKey_NIST_PQC, publicKeyRequest("n", alg).GetPublicKeyFormat(), alg.String())
	}
	assert.Equal(t, kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED,
		publicKeyRequest("n", kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256).GetPublicKeyFormat())

	supported := (&SignerVerifier{}).SupportedAlgorithms()
	for _, id := range []string{AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87,
		AlgorithmMLDSA44ExternalMu, AlgorithmMLDSA65ExternalMu, AlgorithmMLDSA87ExternalMu} {
		assert.Contains(t, supported, id)
		assert.True(t, isMLDSA(algorithmMap[id]), id)
	}
}
