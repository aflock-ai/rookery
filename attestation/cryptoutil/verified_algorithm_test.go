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

package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type opaqueVerifier struct{}

func (opaqueVerifier) KeyID() (string, error)         { return "", nil }
func (opaqueVerifier) Verify(io.Reader, []byte) error { return nil }
func (opaqueVerifier) Bytes() ([]byte, error)         { return nil, nil }

// VerifiedAlgorithm names the registry id a verifier checks under, from its
// key, hash and scheme; a shape the registry lacks, or a verifier it cannot
// see into, is unregistered and never a guess.
func TestVerifiedAlgorithm(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, p256.Public(), p256)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	xv, err := NewX509Verifier(cert, nil, nil, time.Now())
	require.NoError(t, err)
	declared, err := NewVerifierForAlgorithm("ecdsa-p384-sha384", &p384.PublicKey)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		v       Verifier
		id      string
		rsaBits int
	}{
		{"p256 sha256", NewECDSAVerifier(&p256.PublicKey, crypto.SHA256), "ecdsa-p256-sha256", 0},
		{"p256 sha384 is not a registry shape", NewECDSAVerifier(&p256.PublicKey, crypto.SHA384), AlgorithmUnregistered, 0},
		{"p384 sha256", NewECDSAVerifier(&p384.PublicKey, crypto.SHA256), "ecdsa-p384-sha256", 0},
		{"p384 sha384", NewECDSAVerifier(&p384.PublicKey, crypto.SHA384), "ecdsa-p384-sha384", 0},
		{"ed25519", NewED25519Verifier(edPub), "ed25519", 0},
		{"rsa pss", NewRSAVerifier(&rsaKey.PublicKey, crypto.SHA256), "rsa-pss-sha256", 2048},
		{"rsa pkcs1", NewRSAVerifierWithOptions(&rsaKey.PublicKey, crypto.SHA512, WithPKCS1v15()), "rsa-pkcs1-sha512", 2048},
		{"x509 leaf is its key's", xv, "ecdsa-p256-sha256", 0},
		{"declared", declared, "ecdsa-p384-sha384", 0},
		{"unknown verifier", opaqueVerifier{}, AlgorithmUnregistered, 0},
		{"nil", nil, AlgorithmUnregistered, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, bits := VerifiedAlgorithm(tc.v)
			assert.Equal(t, tc.id, id)
			assert.Equal(t, tc.rsaBits, bits)
		})
	}
}
