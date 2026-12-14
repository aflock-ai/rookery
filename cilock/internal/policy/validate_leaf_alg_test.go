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

package policy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A root's leafAlgorithms is checked as cilock verify loads it: an id the
// registry does not list is refused, and a timestamp authority may not
// declare at all.
func TestValidateRootLeafAlgorithms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf-alg root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	cases := map[string]struct {
		roots, tsas string
		refused     string
	}{
		"registered":      {`{"r1": {"certificate": "eA==", "leafAlgorithms": ["ecdsa-p384-sha384"]}}`, `{}`, ""},
		"unregistered":    {`{"r1": {"certificate": "eA==", "leafAlgorithms": ["ES384"]}}`, `{}`, "leaf algorithm"},
		"tsa declaration": {`{"r1": {"certificate": "eA=="}}`, `{"t1": {"certificate": "eA==", "leafAlgorithms": ["ed25519"]}}`, "roots only"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			raw := `{"expires": "2099-01-01T00:00:00Z", "roots": ` + c.roots + `, "timestampauthorities": ` + c.tsas + `,
				"steps": {"build": {"name": "build",
					"functionaries": [{"type": "root", "certConstraint": {"roots": ["r1"], "commonname": "*", "dnsnames": ["*"], "emails": ["*"], "organizations": ["*"], "uris": ["*"]}}],
					"attestations": [{"type": "https://aflock.ai/attestations/command-run/v0.1"}]}}}`
			// A real certificate, so only the algorithm checks can refuse.
			raw = strings.ReplaceAll(raw, `"eA=="`, `"`+cert+`"`)
			res := ValidateRawPolicy(context.Background(), []byte(raw))
			var leafErrs []string
			for _, e := range res.Errors {
				if strings.Contains(e, "leaf algorithm") || strings.Contains(e, "leafAlgorithms") {
					leafErrs = append(leafErrs, e)
				}
			}
			if c.refused == "" {
				assert.Empty(t, leafErrs)
				assert.True(t, res.Valid, "errors: %v", res.Errors)
				return
			}
			require.Len(t, leafErrs, 1, "errors: %v", res.Errors)
			assert.Contains(t, leafErrs[0], c.refused)
			assert.False(t, res.Valid)
		})
	}
}
