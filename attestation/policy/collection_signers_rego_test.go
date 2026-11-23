// jade:ring local

package policy

// Verified signers in the rego input (testifysec/judge#13453 piece 1, design
// docs/design/planned/cilock-nested-policy-vsa.md "Signer identity in the Rego
// input").
//
// A parent policy that consumes a sub-policy's VSA needs to ask "were the leg
// and the ring signed by one agent?". Rego could read another step's
// collections and their verified TSA time, but never who signed them. These
// tests pin:
//
//  1. input.collection.signers and input.steps.<dep>.collections[].signers list
//     the signatures whose verifier matched a step functionary, in the shape
//     externals already get (signerFacts): keyid, x509, emails, uris, assurance.
//  2. The field is absent when no signer qualifies, so a rule reading it is
//     refused rather than passed.
//  3. A payload field of the same name never reaches either location.
//  4. The gate memo key binds the signers: two certificates on one key share a
//     key id, so a verdict computed for one must not replay for the other.

import (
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// agentLeafOnKey mints a SPIFFE agent leaf over an existing key, so two
// certificates can share one key id.
func agentLeafOnKey(t *testing.T, w signerWorld, priv *ecdsa.PrivateKey, spiffe string) *cryptoutil.X509Verifier {
	t.Helper()
	u, err := url.Parse(spiffe)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "agent"},
		URIs:         []*url.URL{u},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, w.ca, &priv.PublicKey, w.caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{w.ca}, time.Now())
	require.NoError(t, err)
	return v
}

func signerList(t *testing.T, v interface{}) []map[string]interface{} {
	t.Helper()
	raw, ok := v.([]interface{})
	require.True(t, ok, "signers must be a list, got %T", v)
	out := make([]map[string]interface{}, 0, len(raw))
	for _, s := range raw {
		out = append(out, s.(map[string]interface{}))
	}
	return out
}

func TestCollectionSigners_DepEntryListsOnlyFunctionaryMatchedSigners(t *testing.T) {
	w := newSignerWorld(t)
	agent := w.leaf(t, nil, "spiffe://platform.example/tenant/t/agent/a1", "")
	other := w.leaf(t, []string{"someone@example.com"}, "", "")
	c := timedCollection(t, "scan", "gitoid:a", tsaScanType, agent, "", 0)
	c.Verifiers = []cryptoutil.Verifier{agent, other}
	c.ValidFunctionaries = []cryptoutil.Verifier{agent}

	entries := collectionEntries(t, buildStepContext([]string{"scan"}, map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{{Collection: c}}}}), "scan")
	require.Len(t, entries, 1)
	signers := signerList(t, entries[0]["signers"])
	require.Len(t, signers, 1, "a signature that matched no functionary is not a signer")
	kid, err := agent.KeyID()
	require.NoError(t, err)
	assert.Equal(t, kid, signers[0]["keyid"])
	assert.Equal(t, true, signers[0]["x509"])
	assert.Equal(t, []interface{}{"spiffe://platform.example/tenant/t/agent/a1"}, signers[0]["uris"])
}

func TestCollectionSigners_AbsentWithoutAFunctionaryAndNeverFromThePayload(t *testing.T) {
	v, kid := tsaTestVerifier(t)
	scan := timedCollection(t, "scan", "gitoid:a", tsaScanType, v, kid, 0)
	scan.ValidFunctionaries = nil

	entries := collectionEntries(t, buildStepContext([]string{"scan"}, map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{{Collection: scan}}}}), "scan")
	_, present := entries[0]["signers"]
	assert.False(t, present, "no functionary-matched signer: the field is absent")

	eval := timedCollection(t, "evaluate", "gitoid:e", tsaEvalType, v, kid, 0)
	eval.ValidFunctionaries = nil
	step := evaluateStep(`package probe
deny[msg] {
    input.collection.signers
    msg := "input.collection.signers exists"
}
deny[msg] {
    c := input.steps.scan.collections[_]
    c.signers
    msg := "input.steps.scan.collections[].signers exists"
}`)
	stepCtx := buildStepRegoContext(step, map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{{Collection: scan}}}}, nil)
	outcome, _, rc := step.gateOne(eval, "", stepCtx)
	assert.Equal(t, gatePassed, outcome, "neither signers field may exist: %v", rc.Reason)
}

// The rule the nested VSA needs: the collection under evaluation and every
// dependency collection were signed by the same agent.
const sameAgentModule = `package probe
deny[msg] {
    mine := {u | u := input.collection.signers[_].uris[_]}
    c := input.steps.scan.collections[_]
    theirs := {u | u := c.signers[_].uris[_]}
    count(mine & theirs) == 0
    msg := "scan was signed by a different agent"
}`

func TestCollectionSigners_SameAgentRuleThroughTheGate(t *testing.T) {
	w := newSignerWorld(t)
	a1 := w.leaf(t, nil, "spiffe://platform.example/tenant/t/agent/a1", "")
	a2 := w.leaf(t, nil, "spiffe://platform.example/tenant/t/agent/a2", "")
	gate := func(scanSigner, evalSigner cryptoutil.Verifier) (gateOutcome, RejectedCollection) {
		scan := timedCollection(t, "scan", "gitoid:a", tsaScanType, scanSigner, "", 0)
		eval := timedCollection(t, "evaluate", "gitoid:e", tsaEvalType, evalSigner, "", 0)
		step := evaluateStep(sameAgentModule)
		stepCtx := buildStepRegoContext(step, map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{{Collection: scan}}}}, nil)
		outcome, _, rc := step.gateOne(eval, "", stepCtx)
		return outcome, rc
	}
	outcome, rc := gate(a1, a1)
	assert.Equal(t, gatePassed, outcome, "one agent signed both: %v", rc.Reason)
	outcome, rc = gate(a1, a2)
	assert.NotEqual(t, gatePassed, outcome)
	require.NotNil(t, rc.Reason)
	assert.Contains(t, rc.Reason.Error(), "different agent")
}

func TestCollectionSigners_GateMemoKeyBindsTheSigners(t *testing.T) {
	w := newSignerWorld(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	a1 := agentLeafOnKey(t, w, priv, "spiffe://platform.example/tenant/t/agent/a1")
	a2 := agentLeafOnKey(t, w, priv, "spiffe://platform.example/tenant/t/agent/a2")
	k1, _ := a1.KeyID()
	k2, _ := a2.KeyID()
	require.Equal(t, k1, k2, "the premise: two certificates on one key share a key id")

	a := timedCollection(t, "evaluate", "", tsaEvalType, a1, "", 0)
	b := timedCollection(t, "evaluate", "", tsaEvalType, a2, "", 0)
	g := newGateMemo().forStep("evaluate", map[string]interface{}{})
	require.NotNil(t, g)
	assert.NotEqual(t, g.key(a), g.key(b))
	assert.Equal(t, g.key(a), g.key(timedCollection(t, "evaluate", "", tsaEvalType, a1, "", 0)))
}
