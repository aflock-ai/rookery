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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An external with peers hands each candidate's rego the other candidates the
// engine admits for the same verify (judge
// docs/design/planned/review-approval-resolves-criticals.md): a person's
// approval of a head is held to the agent review of that head it answers.

// peerStatement is a signed statement of relatedType about the verify's
// subject, signed at signedAt and TSA-stamped at stampedAt for every signer.
func peerStatement(t *testing.T, head string, signedAt, stampedAt time.Time, extra map[string]any, verifiers ...cryptoutil.Verifier) source.StatementEnvelope {
	t.Helper()
	pred := map[string]any{"head": head, "timeVerified": signedAt.UTC().Format(time.RFC3339)}
	for k, v := range extra {
		pred[k] = v
	}
	env := relatedStatementOf(t, relatedType, head, "", "", pred, verifiers...)
	env.VerifiedTimestampsByKeyID = map[string][]time.Time{}
	for _, v := range verifiers {
		kid, err := v.KeyID()
		require.NoError(t, err)
		env.VerifiedTimestampsByKeyID[kid] = []time.Time{stampedAt}
	}
	return env
}

func peersPolicy(w signerWorld, rego []byte, functionaries []Functionary, mutate func(*ExternalAttestation)) Policy {
	ext := ExternalAttestation{
		Name: "review", PredicateType: relatedType, Required: true, SignerInput: true, Peers: true,
		TimestampConstraint: &TimestampConstraint{MaxAge: "24h"},
		Functionaries:       functionaries,
		RegoPolicies:        []RegoPolicy{{Module: rego, Name: "peers.rego"}},
	}
	if mutate != nil {
		mutate(&ext)
	}
	return Policy{
		Expires:              futureExpiry(),
		Roots:                map[string]Root{"root1": {Certificate: w.pem}},
		Steps:                map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{"review": ext},
	}
}

func verifyPeers(t *testing.T, p Policy, envs ...source.StatementEnvelope) (bool, ExternalResult, error) {
	t.Helper()
	src := &relatedSource{self: envs}
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:artifact"}))
	return pass, ext["review"], err
}

// regoPeersHeads passes only for the candidate whose head is "self" and whose
// peers are exactly the heads in want, in order; a candidate of another head
// passes untouched, so only "self" decides.
func regoPeersHeads(want string) []byte {
	return []byte(fmt.Sprintf(`
package test

heads := [p.predicate.head | p := input.peers[_]]

deny[msg] {
	input.attestation.head == "self"
	heads != %s
	msg := sprintf("peer heads %%v", [heads])
}

deny[msg] {
	not regex.match("^[0-9a-f]{64}$", input.self.statementDigest)
	msg := "no self digest"
}

deny[msg] {
	p := input.peers[_]
	not regex.match("^[0-9a-f]{64}$", p.statementDigest)
	msg := "a peer has no digest"
}

deny[msg] {
	p := input.peers[_]
	time.parse_rfc3339_ns(p.timeVerified) != time.parse_rfc3339_ns(p.predicate.timeVerified)
	msg := "a peer's time is not its signed timeVerified"
}

deny[msg] {
	p := input.peers[_]
	not is_array(p.signers)
	msg := "a peer has no signers"
}
`, want))
}

// The newest candidate is "self" so it decides the external.
func TestPeers_ListsTheOtherAdmittedCandidatesOldestFirst(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	b := peerStatement(t, "b", now.Add(-2*time.Minute), now, nil, signer)
	a := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil, signer)
	pass, er, err := verifyPeers(t, peersPolicy(w, regoPeersHeads(`["a", "b"]`), []Functionary{anyFunctionary("root1")}, nil), b, self, a)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// A peer is what the engine would admit as a candidate: a statement no
// functionary accepts, one with no TSA time, and one outside the window are
// not peers, and the candidate is never its own peer.
func TestPeers_OnlyAdmittedCandidatesArePeers(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	stranger := newSignerWorld(t).leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	a := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil, signer)
	unaccepted := peerStatement(t, "x", now.Add(-2*time.Minute), now, nil, stranger)
	unstamped := peerStatement(t, "y", now.Add(-2*time.Minute), now, nil, signer)
	unstamped.VerifiedTimestampsByKeyID = nil
	stale := peerStatement(t, "z", now.Add(-48*time.Hour), now.Add(-48*time.Hour), nil, signer)
	pass, er, err := verifyPeers(t, peersPolicy(w, regoPeersHeads(`["a"]`), []Functionary{anyFunctionary("root1")}, nil), self, unaccepted, a, unstamped, stale, self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// A peer that its own rego refuses is still a peer: an agent critical a newer
// approval stands over is exactly such a candidate.
func TestPeers_ARefusedCandidateIsStillAPeer(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	critical := peerStatement(t, "a", now.Add(-3*time.Minute), now, map[string]any{"severity": "critical"}, signer)
	rego := append(regoPeersHeads(`["a"]`), []byte(`
deny[msg] {
	object.get(input.attestation, "severity", "") == "critical"
	msg := "critical"
}
`)...)
	pass, er, err := verifyPeers(t, peersPolicy(w, rego, []Functionary{anyFunctionary("root1")}, nil), critical, self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// Each peer carries its functionary-matched signers in input.signers' shape,
// so a rule can tell a person's statement from an agent's.
func TestPeers_CarryTheirSigners(t *testing.T) {
	w := newSignerWorld(t)
	agent := w.leaf(t, nil, agentSPIFFE, "")
	person := w.leaf(t, []string{"alice@example.com"}, "", aal2URN)
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, person)
	a := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil, agent)
	b := peerStatement(t, "b", now.Add(-2*time.Minute), now, nil, person)
	rego := append(regoPeersHeads(`["a", "b"]`), []byte(`
emails(p) := [e | s := p.signers[_]; e := object.get(s, "emails", [])[_]]

deny[msg] {
	emails(input.peers[0]) != []
	msg := "the agent peer names a person"
}

deny[msg] {
	emails(input.peers[1]) != ["alice@example.com"]
	msg := sprintf("the person peer names %v", [emails(input.peers[1])])
}
`)...)
	pass, er, err := verifyPeers(t, peersPolicy(w, rego, []Functionary{anyFunctionary("root1")}, nil), a, b, self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// Copies of one payload under different signers are one peer carrying every
// copy's signers, in either source order: which copy came first never decides
// whether a rule sees a person among the signers.
func TestPeers_CopiesUnionTheirSigners(t *testing.T) {
	w := newSignerWorld(t)
	agent := w.leaf(t, nil, agentSPIFFE, "")
	person := w.leaf(t, []string{"alice@example.com"}, "", aal2URN)
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, agent)
	byAgent := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil, agent)
	byPerson := byAgent
	byPerson.Verifiers = []cryptoutil.Verifier{person}
	kid, err := person.KeyID()
	require.NoError(t, err)
	byPerson.VerifiedTimestampsByKeyID = map[string][]time.Time{kid: {now}}
	byPerson.Reference = "copy"
	rego := append(regoPeersHeads(`["a"]`), []byte(`
emails := [e | s := input.peers[0].signers[_]; e := object.get(s, "emails", [])[_]]

deny[msg] {
	count(input.peers[0].signers) != 2
	msg := sprintf("signers %v", [input.peers[0].signers])
}

deny[msg] {
	emails != ["alice@example.com"]
	msg := sprintf("emails %v", [emails])
}
`)...)
	for name, order := range map[string][]source.StatementEnvelope{
		"agent copy first":  {byAgent, byPerson, self},
		"person copy first": {byPerson, byAgent, self},
	} {
		pass, er, err := verifyPeers(t, peersPolicy(w, rego, []Functionary{anyFunctionary("root1")}, nil), order...)
		require.NoError(t, err, name)
		assert.True(t, pass, "%s: %+v", name, er.Rejected)
	}
}

// An envelope whose source reported only nil errors and no verifier is never
// admitted, as a candidate or as a peer: errors.Join of nils is nil, and the
// functionary check must not be skipped on it.
func TestPeers_NilErrorsAndNoVerifierAreRejected(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	ghost := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil)
	ghost.Errors = []error{nil}
	pass, er, err := verifyPeers(t, peersPolicy(w, regoPeersHeads(`[]`), []Functionary{anyFunctionary("root1")}, nil), ghost, self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
	require.Len(t, er.Rejected, 1, "the ghost envelope is rejected, not admitted")
	assert.Contains(t, er.Rejected[0].Reason.Error(), "no verifier")
}

// One payload listed twice is one peer.
func TestPeers_ACopyIsOnePeer(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	a := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil, signer)
	copyOfA := a
	copyOfA.Reference = "another-ref"
	pass, er, err := verifyPeers(t, peersPolicy(w, regoPeersHeads(`["a"]`), []Functionary{anyFunctionary("root1")}, nil), a, copyOfA, self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

// A tie in signed time is ordered by the statement digest.
func TestPeers_TiesOrderByStatementDigest(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	a := peerStatement(t, "a", now.Add(-3*time.Minute), now, nil, signer)
	b := peerStatement(t, "b", now.Add(-3*time.Minute), now, nil, signer)
	da, db := sha256.Sum256(a.Envelope.Payload), sha256.Sum256(b.Envelope.Payload)
	want := `["a", "b"]`
	if hex.EncodeToString(db[:]) < hex.EncodeToString(da[:]) {
		want = `["b", "a"]`
	}
	pass, er, err := verifyPeers(t, peersPolicy(w, regoPeersHeads(want), []Functionary{anyFunctionary("root1")}, nil), b, a, self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}

func TestPeers_PolicyValidation(t *testing.T) {
	w := newSignerWorld(t)
	cases := []struct {
		name   string
		mutate func(*ExternalAttestation)
		want   string
	}{
		{"needs signerInput", func(e *ExternalAttestation) { e.SignerInput = false }, "needs signerInput"},
		{"needs the newest to decide", func(e *ExternalAttestation) { e.TimestampConstraint = nil }, "timestampConstraint"},
		{"not with subjectFrom", func(e *ExternalAttestation) { e.SubjectFrom = &SubjectFrom{Step: "build"} }, "subjectFrom"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := peersPolicy(w, regoAccept, []Functionary{anyFunctionary("root1")}, c.mutate)
			_, _, _, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(&relatedSource{}), WithSubjectDigests([]string{"sha256:artifact"}))
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
}

func TestPeers_InTheSchema(t *testing.T) {
	r := new(jsonschema.Reflector)
	raw, err := json.Marshal(r.Reflect(&ExternalAttestation{}))
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"peers"`)
}

// Without peers the rego reads no input.peers: the option is off by default.
func TestPeers_OffByDefault(t *testing.T) {
	w := newSignerWorld(t)
	signer := w.leaf(t, nil, agentSPIFFE, "")
	now := time.Now().UTC().Truncate(time.Second)
	self := peerStatement(t, "self", now.Add(-1*time.Minute), now, nil, signer)
	rego := []byte(`
package test
deny[msg] {
	input.peers
	msg := "peers present"
}
`)
	pass, er, err := verifyPeers(t, peersPolicy(w, rego, []Functionary{anyFunctionary("root1")}, func(e *ExternalAttestation) { e.Peers = false }), self)
	require.NoError(t, err)
	assert.True(t, pass, "%+v", er.Rejected)
}
