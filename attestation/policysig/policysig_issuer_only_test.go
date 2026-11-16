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

package policysig

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

const ghaIssuer = "https://token.actions.githubusercontent.com"

// issuerOnlyLeaf mints a Fulcio-style leaf whose OIDC issuer extension is
// ghaIssuer and whose identity (URI SAN and the source-repository extension)
// belongs to a repository the verifier never named.
func issuerOnlyLeaf(t *testing.T, parent *x509.Certificate, parentPriv interface{}) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	san, err := url.Parse("https://github.com/other-org/other-repo/.github/workflows/release.yml@refs/heads/main")
	require.NoError(t, err)
	exts, err := certificate.Extensions{
		Issuer:              ghaIssuer,
		SourceRepositoryURI: "https://github.com/other-org/other-repo",
	}.Render()
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{},
		URIs:                  []*url.URL{san},
		ExtraExtensions:       exts,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	tmpl.SerialNumber, err = rand.Int(rand.Reader, big.NewInt(4294967295))
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, parentPriv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, priv
}

func issuerOnlyEnvelope(t *testing.T) (dsse.Envelope, *x509.Certificate, *x509.Certificate, timestamp.FakeTimestamper) {
	t.Helper()
	root, rootPriv := createRoot(t)
	inter, interPriv := createIntermediate(t, root, rootPriv)
	leaf, leafKey := issuerOnlyLeaf(t, inter, interPriv)
	signer, err := cryptoutil.NewSigner(leafKey,
		cryptoutil.SignWithCertificate(leaf),
		cryptoutil.SignWithIntermediates([]*x509.Certificate{inter}),
		cryptoutil.SignWithRoots([]*x509.Certificate{root}),
	)
	require.NoError(t, err)
	fakeTS := timestamp.FakeTimestamper{T: time.Now()}
	env, err := dsse.Sign("application/vnd.test+json", bytes.NewReader([]byte(`{"test":"policy"}`)),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(fakeTS))
	require.NoError(t, err)
	return env, root, inter, fakeTS
}

// TestSecurity_IssuerOnlyExtensionDoesNotPinSigner: an OIDC issuer names who
// issued the token, not whose token it was. Every workflow on every GitHub
// repository gets a certificate with the same issuer extension, so an
// issuer-only constraint must not admit a policy signer.
func TestSecurity_IssuerOnlyExtensionDoesNotPinSigner(t *testing.T) {
	env, root, inter, fakeTS := issuerOnlyEnvelope(t)

	vo := NewVerifyPolicySignatureOptions(
		VerifyWithPolicyCARoots([]*x509.Certificate{root}),
		VerifyWithPolicyCAIntermediates([]*x509.Certificate{inter}),
		VerifyWithPolicyTimestampAuthorities([]timestamp.TimestampVerifier{fakeTS}),
		VerifyWithPolicyFulcioCertExtensions(certificate.Extensions{Issuer: ghaIssuer}),
	)
	require.Error(t, VerifyPolicySignature(context.Background(), env, vo),
		"an issuer-only Fulcio extension must not accept any identity under that issuer as the policy signer")
}

// TestSecurity_IssuerPlusIdentityExtensionStillPins: an issuer alongside an
// extension that does name the signer is still a valid opt-in, and it is
// enforced: the matching repository passes, a different one fails.
func TestSecurity_IssuerPlusIdentityExtensionStillPins(t *testing.T) {
	env, root, inter, fakeTS := issuerOnlyEnvelope(t)
	base := []Option{
		VerifyWithPolicyCARoots([]*x509.Certificate{root}),
		VerifyWithPolicyCAIntermediates([]*x509.Certificate{inter}),
		VerifyWithPolicyTimestampAuthorities([]timestamp.TimestampVerifier{fakeTS}),
	}

	match := NewVerifyPolicySignatureOptions(append(base, VerifyWithPolicyFulcioCertExtensions(certificate.Extensions{
		Issuer: ghaIssuer, SourceRepositoryURI: "https://github.com/other-org/other-repo",
	}))...)
	require.NoError(t, VerifyPolicySignature(context.Background(), env, match))

	mismatch := NewVerifyPolicySignatureOptions(append(base, VerifyWithPolicyFulcioCertExtensions(certificate.Extensions{
		Issuer: ghaIssuer, SourceRepositoryURI: "https://github.com/trusted-org/trusted-repo",
	}))...)
	require.Error(t, VerifyPolicySignature(context.Background(), env, mismatch))
}

// TestExtensionsPinIdentity_EveryField classifies every string field of
// certificate.Extensions. A field Fulcio adds later fails this test until it is
// classified, so it cannot become an identity pin by accident.
func TestExtensionsPinIdentity_EveryField(t *testing.T) {
	pins := map[string]bool{
		"Issuer":                              false,
		"GithubWorkflowTrigger":               false,
		"GithubWorkflowSHA":                   false,
		"GithubWorkflowName":                  false,
		"GithubWorkflowRepository":            true,
		"GithubWorkflowRef":                   false,
		"BuildSignerURI":                      true,
		"BuildSignerDigest":                   false,
		"RunnerEnvironment":                   false,
		"SourceRepositoryURI":                 true,
		"SourceRepositoryDigest":              false,
		"SourceRepositoryRef":                 false,
		"SourceRepositoryIdentifier":          true,
		"SourceRepositoryOwnerURI":            true,
		"SourceRepositoryOwnerIdentifier":     true,
		"BuildConfigURI":                      true,
		"BuildConfigDigest":                   false,
		"BuildTrigger":                        false,
		"RunInvocationURI":                    true,
		"SourceRepositoryVisibilityAtSigning": false,
		"DeploymentEnvironment":               false,
		"Subject":                             true,
	}
	typ := reflect.TypeOf(certificate.Extensions{})
	for _, name := range identityExtensionFields {
		_, ok := typ.FieldByName(name)
		require.True(t, ok, "identityExtensionFields names %s, which certificate.Extensions does not have", name)
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.String {
			continue
		}
		want, ok := pins[f.Name]
		require.True(t, ok, "certificate.Extensions.%s is not classified", f.Name)
		for _, v := range []string{"concrete-value", policy.AllowAllConstraint} {
			var ext certificate.Extensions
			reflect.ValueOf(&ext).Elem().Field(i).SetString(v)
			vo := NewVerifyPolicySignatureOptions(VerifyWithPolicyFulcioCertExtensions(ext))
			require.Equal(t, want && v != policy.AllowAllConstraint, extensionsPinIdentity(vo), "%s=%q", f.Name, v)
		}
	}
}

// TestSecurity_IssuerPlusSharedFieldsDoesNotPinSigner: adding fields that
// every workflow under the issuer carries does not turn an issuer into a pin.
func TestSecurity_IssuerPlusSharedFieldsDoesNotPinSigner(t *testing.T) {
	env, root, inter, fakeTS := issuerOnlyEnvelope(t)
	vo := NewVerifyPolicySignatureOptions(
		VerifyWithPolicyFulcioCertExtensions(certificate.Extensions{Issuer: ghaIssuer, RunnerEnvironment: "github-hosted", BuildTrigger: "push"}),
		VerifyWithPolicyCARoots([]*x509.Certificate{root}),
		VerifyWithPolicyCAIntermediates([]*x509.Certificate{inter}),
		VerifyWithPolicyTimestampAuthorities([]timestamp.TimestampVerifier{fakeTS}),
	)
	require.Error(t, VerifyPolicySignature(context.Background(), env, vo),
		"issuer plus fields every workflow carries (runner environment, trigger) still names no signer")
}
