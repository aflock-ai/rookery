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

package aws

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKMS speaks the AWS KMS JSON protocol (awsJson1_1, X-Amz-Target
// TrentService.<Op>) for one ML-DSA key. Its Sign behaves as KMS documents
// for MessageType EXTERNAL_MU: it signs the 64-byte μ as given (FIPS 204
// §6.2, external μ), so a signature verifies over the original message only
// if the client computed μ exactly as FIPS 204 does. It refuses any other
// MessageType, so a client sending RAW (4096-byte limit) or DIGEST fails.
type fakeKMS struct {
	t        *testing.T
	sk       *mldsa.PrivateKey
	keySpec  string
	mu       sync.Mutex
	signReqs []map[string]any
	signed   map[string]bool // hex(μ)+hex(sig) the fake made
	// validFalse makes Verify answer HTTP 200 with SignatureValid false,
	// which AWS never sends but another endpoint can.
	validFalse bool
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	require.NoError(f.t, err)
	var req map[string]any
	require.NoError(f.t, json.Unmarshal(body, &req))
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	keyID, _ := req["KeyId"].(string)
	f.mu.Lock()
	sk := f.sk
	f.mu.Unlock()
	switch op {
	case "DescribeKey":
		writeJSON(w, map[string]any{"KeyMetadata": map[string]any{
			"KeyId": keyID, "KeySpec": f.keySpec, "KeyUsage": "SIGN_VERIFY",
			"SigningAlgorithms": []string{"ML_DSA_SHAKE_256"},
		}})
	case "GetPublicKey":
		der, err := x509.MarshalPKIXPublicKey(sk.PublicKey())
		require.NoError(f.t, err)
		writeJSON(w, map[string]any{"KeyId": keyID, "PublicKey": der, "KeySpec": f.keySpec})
	case "Sign":
		f.mu.Lock()
		f.signReqs = append(f.signReqs, req)
		f.mu.Unlock()
		msg := decodeBlob(f.t, req["Message"])
		if req["SigningAlgorithm"] != "ML_DSA_SHAKE_256" || req["MessageType"] != "EXTERNAL_MU" || len(msg) != 64 {
			kmsError(w, "ValidationException", "fake KMS: ML-DSA sign needs ML_DSA_SHAKE_256 and a 64-byte EXTERNAL_MU")
			return
		}
		sig, err := sk.Sign(nil, msg, crypto.MLDSAMu)
		require.NoError(f.t, err)
		f.mu.Lock()
		f.signed[hex.EncodeToString(msg)+hex.EncodeToString(sig)] = true
		f.mu.Unlock()
		writeJSON(w, map[string]any{"KeyId": keyID, "Signature": sig, "SigningAlgorithm": "ML_DSA_SHAKE_256"})
	case "Verify":
		msg := decodeBlob(f.t, req["Message"])
		sig := decodeBlob(f.t, req["Signature"])
		f.mu.Lock()
		ok := f.signed[hex.EncodeToString(msg)+hex.EncodeToString(sig)]
		validFalse := f.validFalse
		f.mu.Unlock()
		if validFalse {
			writeJSON(w, map[string]any{"KeyId": keyID, "SignatureValid": false, "SigningAlgorithm": "ML_DSA_SHAKE_256"})
			return
		}
		if req["SigningAlgorithm"] != "ML_DSA_SHAKE_256" || req["MessageType"] != "EXTERNAL_MU" || !ok {
			kmsError(w, "KMSInvalidSignatureException", "fake KMS: signature does not verify")
			return
		}
		writeJSON(w, map[string]any{"KeyId": keyID, "SignatureValid": true, "SigningAlgorithm": "ML_DSA_SHAKE_256"})
	default:
		kmsError(w, "UnsupportedOperationException", op)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	_ = json.NewEncoder(w).Encode(v)
}

func kmsError(w http.ResponseWriter, typ, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	writeJSON(w, map[string]any{"__type": typ, "message": msg})
}

func decodeBlob(t *testing.T, v any) []byte {
	t.Helper()
	var b []byte
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &b))
	return b
}

// newMLDSAKMSSigner returns a SignerVerifier talking to a fake KMS holding
// an ML-DSA key of params.
func newMLDSAKMSSigner(t *testing.T, params mldsa.Parameters, keySpec string, remoteVerify bool) (*SignerVerifier, *fakeKMS) {
	t.Helper()
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Skipf("ML-DSA unavailable in this FIPS module: %v", err)
	}
	f := &fakeKMS{t: t, sk: sk, keySpec: keySpec, signed: map[string]bool{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAFAKE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fake")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")

	ref := "awskms://" + strings.TrimPrefix(srv.URL, "https://") + "/alias/mldsa-test"
	ksp := kms.New(kms.WithRef(ref), kms.WithHash("SHA256"))
	co, ok := ksp.Options[providerName].(*awsClientOptions)
	require.True(t, ok)
	WithInsecureSkipVerify(true)(co)
	WithRemoteVerify(remoteVerify)(co)
	sv, err := LoadSignerVerifier(context.Background(), ksp)
	require.NoError(t, err)
	return sv, f
}

// The KMS signer signs ML-DSA keys as pure ML-DSA with the empty context:
// the signature verifies with crypto/mldsa over the whole message, at every
// key spec, for messages past KMS's 4096-byte RAW limit, locally and through
// KMS Verify.
func TestKMSSignerMLDSA(t *testing.T) {
	for _, tc := range []struct {
		spec   string
		params mldsa.Parameters
	}{
		{"ML_DSA_44", mldsa.MLDSA44()},
		{"ML_DSA_65", mldsa.MLDSA65()},
		{"ML_DSA_87", mldsa.MLDSA87()},
	} {
		for _, remote := range []bool{false, true} {
			name := tc.spec + "/local-verify"
			if remote {
				name = tc.spec + "/remote-verify"
			}
			t.Run(name, func(t *testing.T) {
				sv, f := newMLDSAKMSSigner(t, tc.params, tc.spec, remote)
				for _, msg := range [][]byte{[]byte("small"), bytes.Repeat([]byte("dsse pae "), 2000)} {
					sig, err := sv.Sign(bytes.NewReader(msg))
					require.NoError(t, err)
					assert.Len(t, sig, tc.params.SignatureSize())
					require.NoError(t, mldsa.Verify(f.sk.PublicKey(), msg, sig, nil), "pure ML-DSA, empty context")

					require.NoError(t, sv.Verify(bytes.NewReader(msg), sig))
					assert.Error(t, sv.Verify(bytes.NewReader(append([]byte("x"), msg...)), sig))
				}
				for _, req := range f.signReqs {
					assert.Equal(t, "EXTERNAL_MU", req["MessageType"])
					assert.Equal(t, "ML_DSA_SHAKE_256", req["SigningAlgorithm"])
				}

				// The verifier cryptoutil builds from the KMS public key
				// accepts the signature: the path a policy pinning the
				// key's PEM takes.
				pemBytes, err := sv.Bytes()
				require.NoError(t, err)
				v, err := cryptoutil.NewVerifierFromPEM(pemBytes)
				require.NoError(t, err)
				sig, err := sv.Sign(bytes.NewReader([]byte("policy")))
				require.NoError(t, err)
				require.NoError(t, v.Verify(bytes.NewReader([]byte("policy")), sig))
			})
		}
	}
}

// μ follows FIPS 204 Algorithm 2 with the empty context: a known-answer check
// against crypto/mldsa, which signs a μ and verifies the message.
func TestMLDSAExternalMu(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Skipf("ML-DSA unavailable: %v", err)
	}
	msg := []byte("message")
	mu := mldsaExternalMu(sk.PublicKey().Bytes(), msg)
	require.Len(t, mu, 64)
	sig, err := sk.Sign(nil, mu, crypto.MLDSAMu)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(sk.PublicKey(), msg, sig, nil))
	assert.Error(t, mldsa.Verify(sk.PublicKey(), msg, sig, &mldsa.Options{Context: "x"}))
}

// A KMS that returns a signature that does not verify over the message (a
// changed context, a pre-hash variant, a different key) is refused, not
// handed to the caller.
func TestKMSSignerMLDSARefusesBadSignature(t *testing.T) {
	sv, f := newMLDSAKMSSigner(t, mldsa.MLDSA44(), "ML_DSA_44", false)
	_, err := sv.Sign(bytes.NewReader([]byte("m"))) // caches the public key
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	f.mu.Lock()
	f.sk = other // KMS now signs with a key other than the cached one
	f.mu.Unlock()
	_, err = sv.Sign(bytes.NewReader([]byte("m")))
	require.ErrorContains(t, err, "does not verify")
}

// Remote verify passes only when KMS affirms the signature: an HTTP 200 with
// SignatureValid false is a refusal.
func TestKMSRemoteVerifyRequiresSignatureValid(t *testing.T) {
	sv, f := newMLDSAKMSSigner(t, mldsa.MLDSA44(), "ML_DSA_44", true)
	msg := []byte("m")
	sig, err := sv.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, sv.Verify(bytes.NewReader(msg), sig))
	f.mu.Lock()
	f.validFalse = true
	f.mu.Unlock()
	require.Error(t, sv.Verify(bytes.NewReader(msg), sig))
	require.Error(t, remoteVerifyResult(nil, nil))
}
