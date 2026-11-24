// jade:ring local
// Copyright 2026 The Aflock Authors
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

package fulcio

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	fulciopb "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// opaqueSigner is a crypto.Signer that is not an *ecdsa.PrivateKey, as a
// TPM-resident key is: the private scalar is not reachable, only Sign.
type opaqueSigner struct {
	mu    sync.Mutex
	key   *ecdsa.PrivateKey
	signs int
}

func (o *opaqueSigner) Public() crypto.PublicKey { return o.key.Public() }

func (o *opaqueSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.signs++
	return o.key.Sign(r, digest, opts)
}

// echoFulcio certifies whatever key the request names, as Fulcio does, and
// records the proof of possession so a test can verify it.
type echoFulcio struct {
	URL   string
	mu    sync.Mutex
	proof []byte
	key   string
}

func newEchoFulcio(t *testing.T) *echoFulcio {
	t.Helper()
	caKey := p256Key(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "echo ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	f := &echoFulcio{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PublicKeyRequest struct {
				PublicKey struct {
					Content string `json:"content"`
				} `json:"publicKey"`
				ProofOfPossession []byte `json:"proofOfPossession"`
			} `json:"publicKeyRequest"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(body.PublicKeyRequest.PublicKey.Content))
		if block == nil {
			http.Error(w, "no key", http.StatusBadRequest)
			return
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.proof, f.key = body.PublicKeyRequest.ProofOfPossession, body.PublicKeyRequest.PublicKey.Content
		f.mu.Unlock()
		leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(10 * time.Minute),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}, ca, pub, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp, err := protojson.Marshal(&fulciopb.SigningCertificate{
			Certificate: &fulciopb.SigningCertificate_SignedCertificateEmbeddedSct{
				SignedCertificateEmbeddedSct: &fulciopb.SigningCertificateEmbeddedSCT{Chain: &fulciopb.CertificateChain{Certificates: []string{
					string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
					string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
				}}},
			},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// A key that exists only behind crypto.Signer (the node's TPM key) gets a
// leaf for that key, the proof of possession is made by Sign and verifies
// under it, and the envelope signature is made by Sign too.
func TestWithSignerCertifiesAKeyItCannotExport(t *testing.T) {
	f := newEchoFulcio(t)
	os := &opaqueSigner{key: p256Key(t)}
	token := generateTestToken("", "spiffe://td/tenant/t/node/n")

	s, err := New(WithFulcioURL(f.URL), WithToken(token), WithUseHTTP(true), WithSigner(os)).Signer(context.Background())
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("spiffe://td/tenant/t/node/n"))
	f.mu.Lock()
	proof := f.proof
	f.mu.Unlock()
	require.True(t, ecdsa.VerifyASN1(&os.key.PublicKey, digest[:], proof), "the proof of possession verifies under the signer's key")

	before := os.signs
	sig, err := s.Sign(bytes.NewBufferString("payload"))
	require.NoError(t, err)
	require.Greater(t, os.signs, before, "the envelope signature came from the signer, not a copy of the key")
	payload := sha256.Sum256([]byte("payload"))
	require.True(t, ecdsa.VerifyASN1(&os.key.PublicKey, payload[:], sig))

	want, err := x509.MarshalPKIXPublicKey(&os.key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, want, s.(cryptoutil.TrustBundler).Certificate().RawSubjectPublicKeyInfo)
}

// The leaf must certify the signer, whichever way the signer is given.
func TestWithSignerRefusesALeafForAnotherKey(t *testing.T) {
	url, calls := cannedFulcio(t)
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true),
		WithSigner(&opaqueSigner{key: p256Key(t)})).Signer(context.Background())
	require.ErrorContains(t, err, "does not certify")
	require.Equal(t, 1, *calls)
}

// Only an ECDSA P-256 public key can be certified: the proof of possession and
// the envelope signature are ECDSA over SHA-256.
func TestWithSignerRefusesAKeyThatIsNotP256(t *testing.T) {
	url, calls := cannedFulcio(t)
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true),
		WithSigner(rsaSigner(t))).Signer(context.Background())
	require.ErrorContains(t, err, "P-256")
	require.Zero(t, *calls, "nothing is sent to Fulcio for a key it cannot certify")
}

func rsaSigner(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return k
}

// An explicit signer that is nil is an error: the caller asked for a
// particular key, and must never get a leaf for another one.
func TestWithSignerNilIsRefused(t *testing.T) {
	url, calls := cannedFulcio(t)
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true),
		WithSessionKey(p256Key(t)), WithSigner(nil)).Signer(context.Background())
	require.ErrorContains(t, err, "no signer")
	require.Zero(t, *calls)
}

// A nil pointer behind the interface is as much "no signer" as a nil
// interface; it is refused, never dereferenced.
func TestWithSignerTypedNilIsRefused(t *testing.T) {
	url, calls := cannedFulcio(t)
	var k *ecdsa.PrivateKey
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true),
		WithSigner(k)).Signer(context.Background())
	require.ErrorContains(t, err, "no signer")
	require.Zero(t, *calls)
}

// A P-384 key is refused locally, for a signer and for a session key alike:
// the proof of possession and envelope signatures here are ECDSA P-256.
func TestAKeyThatIsNotP256IsRefusedLocally(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	url, calls := cannedFulcio(t)
	for name, opt := range map[string]Option{"signer": WithSigner(&opaqueSigner{key: k}), "session key": WithSessionKey(k)} {
		_, err = New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true), opt).Signer(context.Background())
		require.ErrorContains(t, err, "P-256", name)
	}
	require.Zero(t, *calls)
}

// cilock's Git signer (gpg.x509.program=cilock: commit, tag and push
// certificate signing) needs a crypto.Signer from the keyless signer for its
// CMS envelope. #22181 wrapped every key in cryptoSignerAdapter, which dropped
// that capability, and every Git signature failed with "did not expose its
// in-memory signing capability". The capability must survive for a fresh key
// and for a key given by WithSigner, sign under the certified key, and never
// hand out the concrete private key.
func TestSignerExposesACryptoSignerForTheCertifiedKey(t *testing.T) {
	f := newEchoFulcio(t)
	token := generateTestToken("", "spiffe://td/tenant/t/node/n")
	cases := map[string][]Option{
		"fresh key":   {},
		"WithSigner":  {WithSigner(&opaqueSigner{key: p256Key(t)})},
		"session key": {WithSessionKey(p256Key(t))},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			opts := append([]Option{WithFulcioURL(f.URL), WithToken(token), WithUseHTTP(true)}, extra...)
			s, err := New(opts...).Signer(context.Background())
			require.NoError(t, err)

			provider, ok := s.(cryptoutil.CryptoSignerProvider)
			require.True(t, ok, "the keyless signer is a CryptoSignerProvider")
			cs := provider.CryptoSigner()
			require.NotNil(t, cs, "the keyless signer exposes a crypto.Signer")
			_, isKey := cs.(*ecdsa.PrivateKey)
			require.False(t, isKey, "the capability must not be the private key itself")

			leafPub, ok := s.(cryptoutil.TrustBundler).Certificate().PublicKey.(*ecdsa.PublicKey)
			require.True(t, ok)
			require.True(t, leafPub.Equal(cs.Public()), "the crypto.Signer is for the certified key")
			digest := sha256.Sum256([]byte("git push certificate"))
			sig, err := cs.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			require.True(t, ecdsa.VerifyASN1(leafPub, digest[:], sig))
		})
	}
}
