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
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/assurance"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An external with signerInput hands its rego the verified signer next to the
// predicate: input.attestation is the bare predicate, input.signers is what the
// engine read off the functionary-matched leaves. A predicate is whatever its
// signer wrote, so a rule that must tell a person from an agent cannot read it
// from the predicate; it reads it here, from the certificate the functionary
// check already accepted.

const signerPredicateType = "https://example.com/signer-input/v1"

// signerLeaf mints a leaf under ca the way the platform Fulcio shapes one: an
// email principal carries the email SAN and the assurance extension; an agent
// carries a SPIFFE URI SAN and no extension.
func signerLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, emails []string, spiffe, acr string) *cryptoutil.X509Verifier {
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
	if spiffe != "" {
		u, err := url.Parse(spiffe)
		require.NoError(t, err)
		tmpl.URIs = []*url.URL{u}
	}
	if acr != "" {
		der, err := asn1.MarshalWithParams(acr, "utf8")
		require.NoError(t, err)
		tmpl.ExtraExtensions = []pkix.Extension{{Id: assurance.OID, Value: der}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{ca}, time.Now())
	require.NoError(t, err)
	return v
}

// regoHumanAAL2 admits only a predicate signed by a person at aal2, reading
// the signer from the engine.
var regoHumanAAL2 = []byte(`
package test

deny[msg] {
	not human_aal2
	msg := "not signed by a person at aal2"
}

human_aal2 {
	s := input.signers[_]
	s.assurance == "aal2"
	count(s.emails) > 0
}
`)

// signerCA is a fresh CA, cached per test through the policy root it returns.
func signerCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	ca, key, _ := generateSelfSignedCert(t, "signer-ca", []string{"TestOrg"})
	return ca, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
}

// The roots map above is built from one CA and the leaves from another unless
// the test shares it; sharedSignerWorld builds both from the same CA.
type signerWorld struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	pem   []byte
}

func newSignerWorld(t *testing.T) signerWorld {
	t.Helper()
	ca, key, p := signerCA(t)
	return signerWorld{ca: ca, caKey: key, pem: p}
}

func (w signerWorld) leaf(t *testing.T, emails []string, spiffe, acr string) *cryptoutil.X509Verifier {
	return signerLeaf(t, w.ca, w.caKey, emails, spiffe, acr)
}

func (w signerWorld) run(t *testing.T, signerInput bool, rego []byte, predicate string, functionaries []Functionary, verifiers ...cryptoutil.Verifier) (bool, ExternalResult, error) {
	t.Helper()
	p := Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps:   map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{
			"review": {
				Name:          "review",
				PredicateType: signerPredicateType,
				Required:      true,
				SignerInput:   signerInput,
				Functionaries: functionaries,
				RegoPolicies:  []RegoPolicy{{Module: rego, Name: "signer.rego"}},
			},
		},
	}
	env := mkExternalEnvelope(t, signerPredicateType, []byte(predicate), verifiers...)
	ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{signerPredicateType: {env}}}
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"}))
	return pass, ext["review"], err
}

func anyFunctionary(roots ...string) Functionary {
	return Functionary{Type: "root", CertConstraint: CertConstraint{
		CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"}, URIs: []string{"*"}, Roots: roots,
	}}
}

const aal2URN = "urn:testifysec:params:acr:nist-800-63b:aal2"
const aal1URN = "urn:testifysec:params:acr:nist-800-63b:aal1"
const agentSPIFFE = "spiffe://platform.example/tenant/t/agent/a1"

func TestSignerInput_PersonAtAAL2Passes(t *testing.T) {
	w := newSignerWorld(t)
	person := w.leaf(t, []string{"cole@example.com"}, "", aal2URN)
	pass, er, err := w.run(t, true, regoHumanAAL2, `{"verdict":"APPROVED"}`, []Functionary{anyFunctionary("root1")}, person)
	require.NoError(t, err)
	assert.True(t, pass)
	assert.Len(t, er.Passed, 1)
}

// An agent leaf carries no assurance extension and no email: it is not a
// person at aal2, whatever its predicate says about itself.
func TestSignerInput_AgentNeverSatisfiesAPersonRule(t *testing.T) {
	w := newSignerWorld(t)
	agent := w.leaf(t, nil, agentSPIFFE, "")
	forged := `{"verdict":"APPROVED","signers":[{"assurance":"aal2","emails":["cole@example.com"]}],"attestation":{"x":1}}`
	pass, er, err := w.run(t, true, regoHumanAAL2, forged, []Functionary{anyFunctionary("root1")}, agent)
	require.Error(t, err, "a required external with every candidate rejected is an error")
	assert.False(t, pass)
	require.Len(t, er.Rejected, 1)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "not signed by a person at aal2",
		"a predicate that claims signers of its own cannot stand in for the engine's")
}

func TestSignerInput_PersonBelowAAL2IsNotAAL2(t *testing.T) {
	w := newSignerWorld(t)
	for name, acr := range map[string]string{"aal1": aal1URN, "no extension": ""} {
		person := w.leaf(t, []string{"cole@example.com"}, "", acr)
		_, er, err := w.run(t, true, regoHumanAAL2, `{"verdict":"APPROVED"}`, []Functionary{anyFunctionary("root1")}, person)
		require.Error(t, err, name)
		require.Len(t, er.Rejected, 1, name)
		assert.Contains(t, er.Rejected[0].Reason.Error(), "not signed by a person at aal2", name)
	}
}

// Only the verifiers a functionary accepted speak. A person at aal2 whose
// signature sits on the envelope but matches no functionary is not a signer.
func TestSignerInput_OnlyFunctionaryMatchedSignersAreReported(t *testing.T) {
	w := newSignerWorld(t)
	agent := w.leaf(t, nil, agentSPIFFE, "")
	stranger := w.leaf(t, []string{"stranger@example.com"}, "", aal2URN)
	agentOnly := Functionary{Type: "root", CertConstraint: CertConstraint{
		CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"}, URIs: []string{agentSPIFFE}, Roots: []string{"root1"},
	}}
	_, er, err := w.run(t, true, regoHumanAAL2, `{"verdict":"APPROVED"}`, []Functionary{agentOnly}, agent, stranger)
	require.Error(t, err)
	require.Len(t, er.Rejected, 1)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "not signed by a person at aal2")
}

// Without the flag the rego input is the bare predicate, exactly as before:
// no signers key, no wrapping.
func TestSignerInput_OffKeepsTheBarePredicateInput(t *testing.T) {
	w := newSignerWorld(t)
	person := w.leaf(t, []string{"cole@example.com"}, "", aal2URN)
	bare := []byte(`
package test
deny[msg] {
	not input.verdict == "APPROVED"
	msg := "the input is not the bare predicate"
}
deny[msg] {
	input.signers
	msg := "signers leaked into a bare-input external"
}
`)
	pass, _, err := w.run(t, false, bare, `{"verdict":"APPROVED"}`, []Functionary{anyFunctionary("root1")}, person)
	require.NoError(t, err)
	assert.True(t, pass)
}

func TestSignerFacts_ReadsTheLeaf(t *testing.T) {
	w := newSignerWorld(t)
	person := w.leaf(t, []string{"cole@example.com"}, "", aal2URN)
	agent := w.leaf(t, nil, agentSPIFFE, "")
	badLevel := w.leaf(t, []string{"x@example.com"}, "", "aal9")
	facts := signerFacts([]cryptoutil.Verifier{person, agent, badLevel})
	require.Len(t, facts, 3)
	assert.Equal(t, "aal2", facts[0]["assurance"])
	assert.Equal(t, []interface{}{"cole@example.com"}, facts[0]["emails"])
	assert.Equal(t, true, facts[0]["x509"])
	assert.Equal(t, "", facts[1]["assurance"])
	assert.Equal(t, []interface{}{agentSPIFFE}, facts[1]["uris"])
	assert.Equal(t, "", facts[2]["assurance"], "an unreadable level is no level, never a default one")
}

func TestSignerFacts_AKeyHasNoCertificateFacts(t *testing.T) {
	v, keyID := newECDSAVerifier(t)
	facts := signerFacts([]cryptoutil.Verifier{v})
	require.Len(t, facts, 1)
	assert.Equal(t, keyID, facts[0]["keyid"])
	assert.Equal(t, false, facts[0]["x509"])
	assert.Equal(t, "", facts[0]["assurance"])
}
