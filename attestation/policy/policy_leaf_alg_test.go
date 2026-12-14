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
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

func leafAlgRootPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "leaf-alg root"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A root's leaf algorithms load into its trust bundle, and an id the registry
// does not list is refused when the policy loads (D-2), never at the first
// signature.
func TestTrustBundlesCarryLeafAlgorithms(t *testing.T) {
	cert := leafAlgRootPEM(t)
	p := Policy{Roots: map[string]Root{"r": {Certificate: cert, LeafAlgorithms: []string{"ecdsa-p384-sha384"}}}}
	bundles, err := p.TrustBundles()
	require.NoError(t, err)
	require.Equal(t, []string{"ecdsa-p384-sha384"}, bundles["r"].LeafAlgorithms)

	for _, bad := range []string{"", "ES384", "ecdsa-p384-sha1", "inferred:ecdsa-p384-sha384"} {
		p := Policy{Roots: map[string]Root{"r": {Certificate: cert, LeafAlgorithms: []string{"ecdsa-p384-sha384", bad}}}}
		_, err := p.TrustBundles()
		require.True(t, errors.Is(err, cryptoutil.ErrAlgorithmNotRegistered), "%q: %v", bad, err)
	}
}

// A timestamp authority's token signer is not checked under leaf algorithms,
// so declaring them there is refused rather than silently ignored.
func TestTimestampAuthorityRefusesLeafAlgorithms(t *testing.T) {
	cert := leafAlgRootPEM(t)
	p := Policy{TimestampAuthorities: map[string]Root{"t": {Certificate: cert, LeafAlgorithms: []string{"ecdsa-p384-sha384"}}}}
	_, err := p.TimestampAuthorityTrustBundles()
	require.ErrorContains(t, err, "only a root may")
	p.TimestampAuthorities["t"] = Root{Certificate: cert}
	_, err = p.TimestampAuthorityTrustBundles()
	require.NoError(t, err)
}

// RequireDeclaredAlgorithms refuses a root that declares no leaf algorithms;
// off, it loads as before.
func TestRequireDeclaredAlgorithmsRefusesUndeclaredRoot(t *testing.T) {
	cert := leafAlgRootPEM(t)
	undeclared := Policy{Roots: map[string]Root{"r": {Certificate: cert}}}
	declared := Policy{Roots: map[string]Root{"r": {Certificate: cert, LeafAlgorithms: []string{"ecdsa-p256-sha256"}}}}
	_, err := undeclared.TrustBundles()
	require.NoError(t, err)

	prev := Hardening()
	t.Cleanup(func() { SetHardening(prev) })
	h := prev
	h.RequireDeclaredAlgorithms = true
	SetHardening(h)

	_, err = undeclared.TrustBundles()
	require.ErrorContains(t, err, "declares no leaf algorithms")
	_, err = declared.TrustBundles()
	require.NoError(t, err)
}

// The field round-trips under its JSON name and is omitted when empty, so a
// root that does not declare serializes byte for byte as before.
func TestRootLeafAlgorithmsJSON(t *testing.T) {
	b, err := json.Marshal(Root{Certificate: []byte("x")})
	require.NoError(t, err)
	require.NotContains(t, string(b), "leafAlgorithms")
	var r Root
	require.NoError(t, json.Unmarshal([]byte(`{"certificate":"eA==","leafAlgorithms":["ed25519"]}`), &r))
	require.Equal(t, []string{"ed25519"}, r.LeafAlgorithms)
	cp := r.DeepCopy()
	cp.LeafAlgorithms[0] = "changed"
	require.Equal(t, "ed25519", r.LeafAlgorithms[0], "DeepCopy copies the declaration")
}

// VerifiedSourceFor carries a root's declaration to the envelopes it reads:
// a P-256 leaf under a root that declares only ecdsa-p384-sha384 is not
// read, and is read under ecdsa-p256-sha256 or no declaration.
func TestVerifiedSourceForHonoursLeafAlgorithms(t *testing.T) {
	root := diffMintCert(t, diffCATemplate("review root"), nil)
	tsaRoot := diffMintCert(t, diffCATemplate("review tsa root"), nil)
	tsaLeaf := diffMintCert(t, &x509.Certificate{
		Subject:   pkix.Name{CommonName: "review tsa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, &tsaRoot)
	tsa := diffTSA{root: tsaRoot.cert, leaf: tsaLeaf.cert, key: tsaLeaf.key}
	functionary := Functionary{Type: "root", CertConstraint: CertConstraint{
		CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"},
		URIs: []string{agentSPIFFE}, Roots: []string{"root1"},
	}}
	mem := source.NewMemorySource()
	require.NoError(t, mem.LoadEnvelope("good", signedReview(t, "1", reviewSigner(t, root, agentSPIFFE), tsa)))

	readRoots := func(roots map[string]Root) []string {
		p := Policy{
			Expires:              futureExpiry(),
			Roots:                roots,
			TimestampAuthorities: map[string]Root{"tsa1": {Certificate: diffPEM(tsa.root)}},
			Steps:                map[string]Step{},
			ExternalAttestations: map[string]ExternalAttestation{"review": {
				Name: "review", PredicateType: relatedType, Required: true,
				Functionaries: []Functionary{functionary},
				RegoPolicies:  []RegoPolicy{{Module: regoRelatedHeads, Name: "related.rego"}},
				Related:       codeReviewRelated,
			}},
		}
		vs, err := p.VerifiedSourceFor(mem)
		require.NoError(t, err)
		got, err := p.RelatedStatements(context.Background(), vs, "review", testChangeKey)
		require.NoError(t, err)
		return relatedHeads(got)
	}
	read := func(leafAlgorithms ...string) []string {
		return readRoots(map[string]Root{"root1": {Certificate: diffPEM(root.cert), LeafAlgorithms: leafAlgorithms}})
	}
	require.Equal(t, []string{"1"}, read())
	require.Equal(t, []string{"1"}, read("ecdsa-p256-sha256"))
	require.Empty(t, read("ecdsa-p384-sha384"), "a P-256 leaf under a root that declares only P-384")
	require.Empty(t, read("ed25519"), "a P-256 leaf under a root that declares only Ed25519")

	// Two ids carrying one certificate: the leaf reaches both, and both
	// declarations narrow, whatever order the map yields them in. Run each
	// shape several times so both iteration orders occur.
	two := func(a, b []string) map[string]Root {
		return map[string]Root{
			"root1": {Certificate: diffPEM(root.cert), LeafAlgorithms: a},
			"root2": {Certificate: diffPEM(root.cert), LeafAlgorithms: b},
		}
	}
	for i := 0; i < 8; i++ {
		require.Empty(t, readRoots(two([]string{"ecdsa-p256-sha256"}, []string{"ecdsa-p384-sha384"})), "disjoint declarations admit nothing")
		require.Empty(t, readRoots(two([]string{"ecdsa-p384-sha384"}, []string{"ecdsa-p256-sha256"})), "disjoint declarations admit nothing")
		require.Equal(t, []string{"1"}, readRoots(two([]string{"ecdsa-p256-sha256", "ecdsa-p384-sha384"}, []string{"ecdsa-p256-sha256"})), "the intersection holds the leaf's id")
		require.Equal(t, []string{"1"}, readRoots(two(nil, []string{"ecdsa-p256-sha256"})), "an undeclared id beside a declaring one")
		require.Empty(t, readRoots(two(nil, []string{"ecdsa-p384-sha384"})), "the declaring id binds though the other declares nothing")
	}
}

// LeafAlgorithmOptions gives one option per declaring bundle and none for a
// bundle that declares nothing.
func TestLeafAlgorithmOptions(t *testing.T) {
	cert, err := cryptoutil.TryParseCertificate(leafAlgRootPEM(t))
	require.NoError(t, err)
	require.Empty(t, LeafAlgorithmOptions(map[string]TrustBundle{"a": {Root: cert}}))
	require.Len(t, LeafAlgorithmOptions(map[string]TrustBundle{
		"a": {Root: cert}, "b": {Root: cert, LeafAlgorithms: []string{"ecdsa-p384-sha384"}},
	}), 1)
}
