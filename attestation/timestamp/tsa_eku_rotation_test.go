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

package timestamp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// #13581: the platform re-issues its TSA certificate with the same key,
// serial and window, only making the timeStamping EKU critical (RFC 3161
// §2.3). Every token embeds the certificate that signed it, so cilock must
// verify tokens from before the rotation (non-critical EKU) and after it
// (critical), both against the platform root.
func TestTokensUnderTheOldAndTheReissuedTSACertificateBothVerify(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "platform root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	tsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	base := x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "platform tsa"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	issue := func(tmpl x509.Certificate) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, root, &tsaKey.PublicKey, rootKey)
		require.NoError(t, err)
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return c
	}
	oldTmpl := base
	oldTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	require.NoError(t, err)
	newTmpl := base
	newTmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}

	for name, leaf := range map[string]*x509.Certificate{"old, non-critical EKU": issue(oldTmpl), "re-issued, critical EKU": issue(newTmpl)} {
		t.Run(name, func(t *testing.T) {
			critical := false
			for _, e := range leaf.Extensions {
				if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
					critical = e.Critical
				}
			}
			require.Equal(t, name == "re-issued, critical EKU", critical)
			payload := []byte("dsse signature bytes")
			_, err := NewVerifier(VerifyWithCerts([]*x509.Certificate{root})).
				Verify(context.Background(), bytes.NewReader(kuToken(t, leaf, tsaKey, payload)), bytes.NewReader(payload))
			require.NoError(t, err)
		})
	}
}
