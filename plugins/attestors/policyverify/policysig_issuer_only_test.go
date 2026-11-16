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

package policyverify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

// TestSecurity_WorkflowVerify_IssuerOnlyRefusesSigner drives the embedder
// entry point: workflow.Verify (and the go-witness compat witness.Verify, an
// alias of it) with VerifyWithPolicyFulcioCertExtensions carrying only an OIDC
// issuer and no VerifyWithPolicyCertConstraints. A policy signed by a cert
// under that issuer for a repository the caller never named must fail the
// policy signature check.
func TestSecurity_WorkflowVerify_IssuerOnlyRefusesSigner(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	const repo = "https://github.com/other-org/other-repo"

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	san, err := url.Parse(repo + "/.github/workflows/release.yml@refs/heads/main")
	require.NoError(t, err)
	exts, err := certificate.Extensions{Issuer: issuer, SourceRepositoryURI: repo}.Render()
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		URIs:            []*url.URL{san},
		ExtraExtensions: exts,
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	signer, err := cryptoutil.NewSigner(leafKey,
		cryptoutil.SignWithCertificate(leaf),
		cryptoutil.SignWithRoots([]*x509.Certificate{root}),
	)
	require.NoError(t, err)
	fakeTS := timestamp.FakeTimestamper{T: time.Now()}
	env, err := dsse.Sign("https://witness.testifysec.com/policy/v0.1", bytes.NewReader([]byte(`{"expires":"2099-01-01T00:00:00Z","steps":{}}`)),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(fakeTS))
	require.NoError(t, err)

	verify := func(ext certificate.Extensions) error {
		_, err := workflow.Verify(context.Background(), env, nil,
			workflow.VerifyWithPolicyCARoots([]*x509.Certificate{root}),
			workflow.VerifyWithPolicyTimestampAuthorities([]timestamp.TimestampVerifier{fakeTS}),
			workflow.VerifyWithPolicyFulcioCertExtensions(ext),
		)
		return err
	}

	err = verify(certificate.Extensions{Issuer: issuer})
	require.ErrorContains(t, err, "failed to verify policy signature",
		"an issuer-only extension must not admit any signer under that issuer")

	// Control: naming the repository gets the same signer past the signature
	// check, so the refusal above is the identity gate and not a broken fixture.
	err = verify(certificate.Extensions{Issuer: issuer, SourceRepositoryURI: repo})
	if err != nil {
		require.NotContains(t, err.Error(), "failed to verify policy signature")
	}
}
