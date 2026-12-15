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

package policy

import (
	"context"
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

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #12665 ask 2 (alps-2-boundary-attestation.md, Decided): a boundary record
// whose signer is not the node credits nothing, and the policy enforces it
// where it admits a signer, not in the attestor. The attacker here is an
// enrolled agent: it holds a genuine leaf under the platform root, writes a
// launch-boundary statement describing the cage it wishes it were in, and
// signs it. A policy whose functionary admits the tenant's whole trust domain
// (`tenant/<t>/*`, which admits nodes on paper, alps2-node-spiffe.md:158) or
// everything (`*`) must still refuse it.

// boundaryLeaf mints a leaf under w's CA carrying exactly the given URI SANs
// and emails, so a test can build every disguise of a node principal.
func boundaryLeaf(t *testing.T, w signerWorld, emails []string, uris ...string) *cryptoutil.X509Verifier {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(time.Now().UnixNano()),
		Subject:        pkix.Name{CommonName: "signer"},
		EmailAddresses: emails,
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for _, s := range uris {
		u, perr := url.Parse(s)
		require.NoError(t, perr)
		tmpl.URIs = append(tmpl.URIs, u)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, w.ca, &priv.PublicKey, w.caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{w.ca}, time.Now())
	require.NoError(t, err)
	return v
}

func runBoundaryExternal(t *testing.T, w signerWorld, predicateType string, functionaries []Functionary, verifiers ...cryptoutil.Verifier) (bool, ExternalResult, error) {
	t.Helper()
	p := Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps:   map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{
			"boundary": {
				Name:          "boundary",
				PredicateType: predicateType,
				Required:      true,
				SignerInput:   true,
				Functionaries: functionaries,
				RegoPolicies:  []RegoPolicy{{Module: regoAccept, Name: "accept.rego"}},
			},
		},
	}
	env := mkExternalEnvelope(t, predicateType, []byte(`{"profile":"systemd-linux"}`), verifiers...)
	ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{predicateType: {env}}}
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"}))
	return pass, ext["boundary"], err
}

func uriFunctionary(uri string) Functionary {
	return Functionary{Type: "root", CertConstraint: CertConstraint{
		CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"}, URIs: []string{uri}, Roots: []string{"root1"},
	}}
}

// nodeObservedTypesUnderTest is every predicate only a node signs today, plus
// a future version: a new version of a node record is still a node record.
var nodeObservedTypesUnderTest = []string{
	nodeevidence.BoundaryPredicateType,
	nodeevidence.BoundaryV5PredicateType,
	nodeevidence.BoundaryV6PredicateType,
	"https://aflock.ai/attestations/launch-boundary/v7",
	nodeevidence.PrivilegePredicateType,
	nodeevidence.PrivilegePredicateTypeV3,
	nodeevidence.PrivilegePredicateTypeV2,
	nodeevidence.PrivilegePredicateTypeV1,
	nodeevidence.EgressLogPredicateType,
}

func TestBoundaryRecordSignedByAnAgentCreditsNothing(t *testing.T) {
	w := newSignerWorld(t)
	const tenant = "bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16"
	node, err := nodeevidence.NodeSPIFFEID("platform.example", tenant, "0b6f7f8e-2d4c-5a7e-9a1b-3c4d5e6f7a8b")
	require.NoError(t, err)
	agentURI := "spiffe://platform.example/tenant/" + tenant + "/agent/a1"
	tenantWide := "spiffe://platform.example/tenant/" + tenant + "/*"

	agent := boundaryLeaf(t, w, nil, agentURI)
	nodeLeaf := boundaryLeaf(t, w, nil, node)
	keyOnly, keyID := newECDSAVerifier(t)
	// The agent's own key, pinned by the policy, wrapped in a certificate the
	// agent made itself under its own CA and naming the node.
	selfMade := boundaryLeaf(t, newSignerWorld(t), nil, node)
	selfMadeID, err := selfMade.KeyID()
	require.NoError(t, err)
	pinnedAndRooted := uriFunctionary(tenantWide)
	pinnedAndRooted.PublicKeyID = selfMadeID

	refused := []struct {
		name          string
		functionaries []Functionary
		signer        cryptoutil.Verifier
	}{
		{"an agent leaf under the tenant-wide functionary", []Functionary{uriFunctionary(tenantWide)}, agent},
		{"an agent leaf under a functionary that admits anything", []Functionary{anyFunctionary("root1")}, agent},
		{"an agent leaf under a functionary naming that agent exactly", []Functionary{uriFunctionary(agentURI)}, agent},
		{"a bare key the policy pins names no principal", []Functionary{{Type: "publickey", PublicKeyID: keyID}}, keyOnly},
		{"a pinned key wrapped in a self-made node certificate", []Functionary{{Type: "publickey", PublicKeyID: selfMadeID}}, selfMade},
		{"a pinned key beside roots that do not issue its certificate", []Functionary{pinnedAndRooted}, selfMade},
		{"a person's leaf", []Functionary{anyFunctionary("root1")}, boundaryLeaf(t, w, []string{"cole@example.com"})},
		{"a leaf naming the node and the agent", []Functionary{anyFunctionary("root1")}, boundaryLeaf(t, w, nil, node, agentURI)},
		{"a leaf naming the node beside an email", []Functionary{anyFunctionary("root1")}, boundaryLeaf(t, w, []string{"a@example.com"}, node)},
		{"a node id with an extra segment", []Functionary{anyFunctionary("root1")}, boundaryLeaf(t, w, nil, node+"/x")},
		{"a node id behind a dot segment", []Functionary{anyFunctionary("root1")}, boundaryLeaf(t, w, nil, strings.Replace(node, "/node/", "/./node/", 1))},
	}
	for _, pt := range nodeObservedTypesUnderTest {
		for _, tc := range refused {
			t.Run(pt+"/"+tc.name, func(t *testing.T) {
				pass, er, err := runBoundaryExternal(t, w, pt, tc.functionaries, tc.signer)
				require.Error(t, err, "a required external whose only candidate is refused fails")
				assert.False(t, pass)
				assert.Empty(t, er.Passed)
				require.Len(t, er.Rejected, 1)
				var notNode ErrBoundarySignerNotNode
				require.True(t, errors.As(er.Rejected[0].Reason, &notNode), "want ErrBoundarySignerNotNode, got %v", er.Rejected[0].Reason)
			})
		}

		t.Run(pt+"/the node's own leaf is credited", func(t *testing.T) {
			pass, er, err := runBoundaryExternal(t, w, pt, []Functionary{uriFunctionary(tenantWide)}, nodeLeaf)
			require.NoError(t, err)
			assert.True(t, pass)
			assert.Len(t, er.Passed, 1)
		})

		t.Run(pt+"/an agent co-signature neither blocks the node nor speaks", func(t *testing.T) {
			pass, er, err := runBoundaryExternal(t, w, pt, []Functionary{uriFunctionary(tenantWide)}, agent, nodeLeaf)
			require.NoError(t, err)
			assert.True(t, pass)
			require.Len(t, er.Passed, 1)
			require.NotEmpty(t, er.Passed[0].Signers)
			for _, v := range er.Passed[0].Signers {
				x, ok := v.(*cryptoutil.X509Verifier)
				require.True(t, ok)
				assert.Equal(t, node, x.Certificate().URIs[0].String(), "only the node is a functionary-matched signer")
			}
		})
	}

	t.Run("an agent may still sign a predicate that is not a node record", func(t *testing.T) {
		pass, _, err := runBoundaryExternal(t, w, signerPredicateType, []Functionary{uriFunctionary(tenantWide)}, agent)
		require.NoError(t, err)
		assert.True(t, pass)
	})
}

// The related-statement search admits a statement only if its signer would
// satisfy the external's functionaries, so the same rule applies there.
func TestSignedByFunctionaryRefusesAnAgentNodeRecord(t *testing.T) {
	w := newSignerWorld(t)
	node, err := nodeevidence.NodeSPIFFEID("platform.example", "bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16", "0b6f7f8e-2d4c-5a7e-9a1b-3c4d5e6f7a8b")
	require.NoError(t, err)
	p := Policy{Roots: map[string]Root{"root1": {Certificate: w.pem}}}
	roots, err := p.TrustBundles()
	require.NoError(t, err)
	fs := []Functionary{anyFunctionary("root1")}
	agentEnv := source.StatementEnvelope{Verifiers: []cryptoutil.Verifier{boundaryLeaf(t, w, nil, agentSPIFFE)}}
	nodeEnv := source.StatementEnvelope{Verifiers: []cryptoutil.Verifier{boundaryLeaf(t, w, nil, node)}}
	assert.False(t, signedByFunctionary(context.Background(), nil, agentEnv, nodeevidence.BoundaryV6PredicateType, fs, roots))
	assert.True(t, signedByFunctionary(context.Background(), nil, nodeEnv, nodeevidence.BoundaryV6PredicateType, fs, roots))
	assert.True(t, signedByFunctionary(context.Background(), nil, agentEnv, signerPredicateType, fs, roots))
}

// A node signs no collection (alps2-contract.md A11), so a node record inside
// a collection is the collection signer's own claim. A step that requires one
// would credit exactly what the decision forbids; the policy is refused at
// load, so the mistake is loud.
func TestStepRequiringANodeRecordIsRefused(t *testing.T) {
	for _, pt := range nodeObservedTypesUnderTest {
		p := Policy{
			Expires: futureExpiry(),
			Steps: map[string]Step{"build": {
				Name:          "build",
				Functionaries: []Functionary{anyFunctionary("root1")},
				Attestations:  []Attestation{{Type: pt}},
			}},
		}
		err := p.Validate()
		require.Error(t, err, pt)
		var notNode ErrBoundarySignerNotNode
		require.True(t, errors.As(err, &notNode), "%s: want ErrBoundarySignerNotNode, got %v", pt, err)
	}
}
