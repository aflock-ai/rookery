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

package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

// uriLeafVerifier returns an X509 verifier whose leaf has the given URI SANs
// and, when buildSignerURI is set, the Fulcio Build Signer URI extension.
func uriLeafVerifier(t *testing.T, buildSignerURI string, uris ...string) *cryptoutil.X509Verifier {
	t.Helper()
	ca, caKey, _ := generateSelfSignedCert(t, "TestCA", []string{"TestOrg"})
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(14793),
		Subject:      pkix.Name{CommonName: "signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for _, s := range uris {
		u, perr := url.Parse(s)
		require.NoError(t, perr)
		template.URIs = append(template.URIs, u)
	}
	if buildSignerURI != "" {
		exts, rerr := certificate.Extensions{Issuer: "https://gitlab.example.com", BuildSignerURI: buildSignerURI}.Render()
		require.NoError(t, rerr)
		template.ExtraExtensions = exts
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &priv.PublicKey, caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return newVerifierForLeaf(t, leaf, ca)
}

// TestNodeBuilderIDNeedsTheNodeAsSigner is courts' threat from
// docs/design/planned/cilockd-slsa-build-l3.md §8.3: a GitLab job asks for an
// `aud: sigstore` id_token, gets a Fulcio leaf naming its own pipeline, and
// signs SLSA provenance whose builder.id is the node's SPIFFE ID. On main
// before this change checkSLSAProvenance returned nil for any builder.id
// without "/.github/workflows/" in it, so the forgery passed.
func TestNodeBuilderIDNeedsTheNodeAsSigner(t *testing.T) {
	node, err := nodeevidence.NodeSPIFFEID("platform.testifysec.com",
		"bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16", "0b6f7f8e-2d4c-5a7e-9a1b-3c4d5e6f7a8b")
	require.NoError(t, err)
	otherNode, err := nodeevidence.NodeSPIFFEID("platform.testifysec.com",
		"bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16", "1c7a8b9c-3e5d-5b8f-8b2c-4d5e6f7a8b9c")
	require.NoError(t, err)

	jobURI := "https://gitlab.example.com/group/proj//.gitlab-ci.yml@refs/heads/main"
	jobLeaf := uriLeafVerifier(t, jobURI, jobURI)
	nodeLeaf := uriLeafVerifier(t, "", node)
	otherNodeLeaf := uriLeafVerifier(t, "", otherNode)
	nodeAndMore := uriLeafVerifier(t, "", node, jobURI)
	keyOnly, _ := newECDSAVerifier(t)

	cases := []struct {
		name    string
		id      string
		signers []cryptoutil.Verifier
		backed  bool
	}{
		{"a job's own Fulcio leaf cannot sign as the node (the forgery)", node, []cryptoutil.Verifier{jobLeaf}, false},
		{"a bare key cannot back a node builder in the policy path", node, []cryptoutil.Verifier{keyOnly}, false},
		{"no authorized signer", node, nil, false},
		{"another node's leaf cannot sign for this node", node, []cryptoutil.Verifier{otherNodeLeaf}, false},
		{"a leaf naming the node and something else is not the node", node, []cryptoutil.Verifier{nodeAndMore}, false},
		{"the node's own leaf backs it", node, []cryptoutil.Verifier{jobLeaf, nodeLeaf}, true},
		{"trailing slash is node-looking, not exact", node + "/", []cryptoutil.Verifier{nodeLeaf}, false},
		{"an extra segment is node-looking, not exact", node + "/x", []cryptoutil.Verifier{nodeLeaf}, false},
		{"upper-case scheme is node-looking, not exact", "SPIFFE" + strings.TrimPrefix(node, "spiffe"), []cryptoutil.Verifier{nodeLeaf}, false},
		{"a dot segment cannot hide the node shape", strings.Replace(node, "/node/", "/./node/", 1), []cryptoutil.Verifier{nodeLeaf}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder(tc.id))
			err := checkSLSAProvenance(att, tc.signers, slsaProvenanceV1PredicateType)
			if tc.backed {
				require.NoError(t, err)
				return
			}
			var unbacked ErrSLSANodeBuilderUnbacked
			require.True(t, errors.As(err, &unbacked), "want ErrSLSANodeBuilderUnbacked, got %v", err)
		})
	}

	t.Run("a workflow builder is unchanged", func(t *testing.T) {
		att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder(provenanceWorkflowBuilderID))
		require.NoError(t, checkSLSAProvenance(att, []cryptoutil.Verifier{fulcioVerifier(t, provenanceWorkflowBuilderID)}, slsaProvenanceV1PredicateType))
	})
	t.Run("a non-spiffe id with a node path is not a node", func(t *testing.T) {
		att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder("https://example.com/tenant/x/node/y"))
		require.NoError(t, checkSLSAProvenance(att, []cryptoutil.Verifier{keyOnly}, slsaProvenanceV1PredicateType))
	})
}

// TestUnparseableBuilderIDRefused: SLSA v1 requires builder.id to be a URI
// (TypeURI). Before, checkSLSAProvenance ran the node rule only when url.Parse
// accepted the id, so "<node id>%zz" skipped it and was admitted with no
// signer behind it, while "<node id>/x" was refused.
func TestUnparseableBuilderIDRefused(t *testing.T) {
	node, err := nodeevidence.NodeSPIFFEID("platform.testifysec.com",
		"bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16", "0b6f7f8e-2d4c-5a7e-9a1b-3c4d5e6f7a8b")
	require.NoError(t, err)
	nodeLeaf := uriLeafVerifier(t, "", node)
	keyOnly, _ := newECDSAVerifier(t)

	refused := []struct {
		name    string
		id      string
		signers []cryptoutil.Verifier
	}{
		{"a node id with a bad escape and no signer", node + "%zz", nil},
		{"a node id with a bad escape and a bare key", node + "%zz", []cryptoutil.Verifier{keyOnly}},
		{"a node id with a bad escape, even beside the node's leaf", node + "%zz", []cryptoutil.Verifier{nodeLeaf}},
		{"an ordinary id with a bad escape", "https://example.com/builder%zz", []cryptoutil.Verifier{keyOnly}},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder(tc.id))
			err := checkSLSAProvenance(att, tc.signers, slsaProvenanceV1PredicateType)
			var invalid ErrSLSABuilderIDInvalid
			require.True(t, errors.As(err, &invalid), "want ErrSLSABuilderIDInvalid, got %v", err)
			require.Equal(t, tc.id, invalid.BuilderID)
		})
	}

	t.Run("the node's own leaf still backs the valid node id", func(t *testing.T) {
		att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder(node))
		require.NoError(t, checkSLSAProvenance(att, []cryptoutil.Verifier{nodeLeaf}, slsaProvenanceV1PredicateType))
	})
	t.Run("an ordinary valid id is still admitted", func(t *testing.T) {
		att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder("https://aflock.ai/cilock/inline/github-actions@v1"))
		require.NoError(t, checkSLSAProvenance(att, []cryptoutil.Verifier{keyOnly}, slsaProvenanceV1PredicateType))
	})
	t.Run("a valid escape is still admitted", func(t *testing.T) {
		att := attestation.NewRawAttestation(slsaProvenanceV1PredicateType, slsaPredicateWithBuilder("https://example.com/builder%20x"))
		require.NoError(t, checkSLSAProvenance(att, []cryptoutil.Verifier{keyOnly}, slsaProvenanceV1PredicateType))
	})
}
