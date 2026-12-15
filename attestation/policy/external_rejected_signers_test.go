// jade:ring local

package policy

import (
	"context"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A candidate the external's functionaries admitted and its rego then refused
// still names who signed it (judge docs/design/planned/pushgate-human-review-mcp.md,
// addendum 2026-12-14): the platform links such a refused review to the pushed
// repository so a person can be asked about it. A candidate refused before
// admission names no signer.

var regoDenyAll = []byte(`
package test
deny[msg] {
    msg := "fixture-rego-denial-7f3a"
}
`)

const rejectedSignersType = "https://aflock.ai/attestations/code-review/v0.5"

func runRejectingExternal(t *testing.T, w signerWorld, functionaries []Functionary, rego []byte, verifiers ...cryptoutil.Verifier) ExternalResult {
	t.Helper()
	p := Policy{
		Expires: futureExpiry(),
		Roots:   map[string]Root{"root1": {Certificate: w.pem}},
		Steps:   map[string]Step{},
		ExternalAttestations: map[string]ExternalAttestation{
			"code-review": {
				Name:          "code-review",
				PredicateType: rejectedSignersType,
				Required:      true,
				Functionaries: functionaries,
				RegoPolicies:  []RegoPolicy{{Module: rego, Name: "review.rego"}},
			},
		},
	}
	env := mkExternalEnvelope(t, rejectedSignersType, []byte(`{"verdict":"CHANGES_REQUESTED","severity":"critical"}`), verifiers...)
	ms := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{rejectedSignersType: {env}}}
	_, _, ext, _ := p.VerifyWithExternals(context.Background(), WithVerifiedSource(ms), WithSubjectDigests([]string{"sha256:artifact"}))
	return ext["code-review"]
}

func TestRejectedExternalNamesTheSignerItsFunctionariesAdmitted(t *testing.T) {
	w := newSignerWorld(t)
	const agentURI = "spiffe://platform.example/tenant/t1/agent/reviewer"
	reviewer := boundaryLeaf(t, w, nil, agentURI)

	er := runRejectingExternal(t, w, []Functionary{uriFunctionary(agentURI)}, regoDenyAll, reviewer)
	assert.Empty(t, er.Passed)
	require.Len(t, er.Rejected, 1)
	require.Len(t, er.Rejected[0].Signers, 1, "a rego refusal after admission keeps the admitted signer")
	require.Error(t, er.Rejected[0].Reason)
	assert.Contains(t, er.Rejected[0].Reason.Error(), "fixture-rego-denial-7f3a", "the fixture's own rego denial refused it, not an earlier check")
	x, ok := er.Rejected[0].Signers[0].(*cryptoutil.X509Verifier)
	require.True(t, ok)
	assert.Equal(t, agentURI, x.Certificate().URIs[0].String())
}

func TestRejectedExternalRefusedAtAdmissionNamesNoSigner(t *testing.T) {
	w := newSignerWorld(t)
	stranger := boundaryLeaf(t, w, nil, "spiffe://platform.example/tenant/t1/agent/stranger")

	er := runRejectingExternal(t, w, []Functionary{uriFunctionary("spiffe://platform.example/tenant/t1/agent/reviewer")}, regoAccept, stranger)
	assert.Empty(t, er.Passed)
	require.Len(t, er.Rejected, 1, "a signer no functionary names is refused at admission")
	assert.Empty(t, er.Rejected[0].Signers, "a candidate refused at admission names no signer")
}
