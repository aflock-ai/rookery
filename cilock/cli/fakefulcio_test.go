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

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/stretchr/testify/require"
)

// fakeFulcio is an HTTP Fulcio (the /api/v2/signingCert REST shape the fulcio
// signer provider speaks with use-http) that mints a leaf certificate for the
// public key each request carries, chained to a throwaway CA, and records every
// certificate request together with an observation the test supplies at that
// instant -- typically "had the wrapped command finished yet?". It is the real
// provider end to end; only the CA is fake.
type fakeFulcio struct {
	URL string
	// CA issues every leaf, so a test can trust it as a policy root.
	CA *x509.Certificate

	mu       sync.Mutex
	requests []fakeFulcioRequest
	// failNext answers that many upcoming certificate requests with the HTTP
	// 400 production Fulcio returned on 2026-10-23 (#15210), after recording
	// them.
	failNext int
}

// FailNext makes the next n certificate requests fail the way a transient
// identity-token rejection does.
func (f *fakeFulcio) FailNext(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext = n
}

type fakeFulcioRequest struct {
	At       time.Time
	Observed bool
	// Body is the raw certificate request, so a test can prove what did — and
	// did not — travel to the certificate authority.
	Body string
}

func newFakeFulcio(t *testing.T, observe func() bool) *fakeFulcio {
	return newFakeFulcioShaped(t, observe, nil)
}

// newFakeFulcioShaped is newFakeFulcio with control over the leaf it mints.
// shape runs after the defaults are filled in and receives the OIDC token the
// request presented, so a test can make the certificate depend on the token
// that bought it — which is how an agent run's SPIFFE subject is proven to come
// from the exchanged token rather than from the fake's own imagination.
func newFakeFulcioShaped(t *testing.T, observe func() bool, shape func(leaf *x509.Certificate, token string)) *fakeFulcio {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake fulcio test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	f := &fakeFulcio{CA: caCert}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/signingCert" {
			http.NotFound(w, r)
			return
		}
		observed := observe != nil && observe()
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.requests = append(f.requests, fakeFulcioRequest{At: time.Now(), Observed: observed, Body: string(raw)})
		fail := f.failNext > 0
		if fail {
			f.failNext--
		}
		f.mu.Unlock()
		if fail {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"code":3,"message":"There was an error processing the identity token","details":[]}`)
			return
		}

		var body struct {
			Credentials struct {
				OIDCIdentityToken string `json:"oidcIdentityToken"`
			} `json:"credentials"`
			PublicKeyRequest struct {
				PublicKey struct {
					Content string `json:"content"`
				} `json:"publicKey"`
			} `json:"publicKeyRequest"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode([]byte(body.PublicKeyRequest.PublicKey.Content))
		if block == nil {
			http.Error(w, "no public key PEM in request", http.StatusBadRequest)
			return
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		leaf := &x509.Certificate{
			SerialNumber:   big.NewInt(time.Now().UnixNano()),
			Subject:        pkix.Name{CommonName: "fake fulcio leaf"},
			EmailAddresses: []string{"alice@acme.com"},
			NotBefore:      time.Now().Add(-time.Minute),
			NotAfter:       time.Now().Add(10 * time.Minute),
			KeyUsage:       x509.KeyUsageDigitalSignature,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		}
		if shape != nil {
			shape(leaf, body.Credentials.OIDCIdentityToken)
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, pub, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"signedCertificateEmbeddedSct": map[string]any{
				"chain": map[string]any{"certificates": []string{leafPEM, caPEM}},
			},
		})
	}))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// Requests returns a snapshot of every certificate request served so far.
func (f *fakeFulcio) Requests() []fakeFulcioRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeFulcioRequest(nil), f.requests...)
}

// unverifiedJWT builds a compact JWS carrying the given claims with a
// placeholder signature. Nothing on the cilock side verifies the token -- the
// provider reads its claims unverified and forwards it to Fulcio -- so this is
// exactly the shape a static --signer-fulcio-token arrives in.
func unverifiedJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc(payload) + "." + enc([]byte("unverified"))
}

// staticFulcioSignerOptions builds the setter list loadSigners receives for the
// fulcio provider, closing over *token so a test (or a refresher) can swap the
// token the provider is rebuilt with -- the same pointer-to-flag-storage shape
// internal/options addFlags produces, which is what lets the deferred signer
// pick up a token installed after the signers were loaded.
func staticFulcioSignerOptions(fulcioURL string, token *string) options.SignerOptions {
	return options.SignerOptions{"fulcio": {func(sp signer.SignerProvider) (signer.SignerProvider, error) {
		fsp, ok := sp.(fulciosigner.FulcioSignerProvider)
		if !ok {
			return nil, fmt.Errorf("provided signer provider is not a fulcio signer provider")
		}
		fulciosigner.WithFulcioURL(fulcioURL)(&fsp)
		fulciosigner.WithToken(*token)(&fsp)
		fulciosigner.WithUseHTTP(true)(&fsp)
		return fsp, nil
	}}}
}

// staticFulcioTokenPathOptions is staticFulcioSignerOptions for a token read
// from a file (--signer-fulcio-token-path).
func staticFulcioTokenPathOptions(fulcioURL, tokenPath string) options.SignerOptions {
	return options.SignerOptions{"fulcio": {func(sp signer.SignerProvider) (signer.SignerProvider, error) {
		fsp, ok := sp.(fulciosigner.FulcioSignerProvider)
		if !ok {
			return nil, fmt.Errorf("provided signer provider is not a fulcio signer provider")
		}
		fulciosigner.WithFulcioURL(fulcioURL)(&fsp)
		fulciosigner.WithTokenPath(tokenPath)(&fsp)
		fulciosigner.WithUseHTTP(true)(&fsp)
		return fsp, nil
	}}}
}

var onlyFulcio = map[string]struct{}{"fulcio": {}}
