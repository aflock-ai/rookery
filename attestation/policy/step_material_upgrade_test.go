// jade:ring local

package policy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
)

// material/v0.4 is a one-way upgrade of material/v0.3, and a v0.4 body that
// signed read conflicts never answers a v0.3 pin (#13477, design
// docs/design/planned/trace-material-read-conflicts.md section 9 rule 2).
// Rego written for v0.3 cannot see a disputed path, because the v0.4 leaves
// omit it, so a deny rule keyed on that path would silently pass.

const (
	materialV03        = "https://aflock.ai/attestations/material/v0.3"
	materialV03Witness = "https://witness.dev/attestations/material/v0.3"
	disputedPath       = "src/main.go"
)

// v04Body is a decoded material/v0.4 body: the raw predicate plus the
// conflicts the material attestor would have decoded from it.
type v04Body struct {
	*attestation.RawAttestation
	conflicts map[string][]cryptoutil.DigestSet
}

func (b *v04Body) MaterialConflicts() map[string][]cryptoutil.DigestSet { return b.conflicts }

func v04Att(conflicted bool) attestation.CollectionAttestation {
	b := &v04Body{RawAttestation: attestation.NewRawAttestation(attestation.MaterialTypeV04, json.RawMessage(`{"treeSize":1}`))}
	if conflicted {
		b.conflicts = map[string][]cryptoutil.DigestSet{disputedPath: {
			{{Hash: crypto.SHA256}: "1111111111111111111111111111111111111111111111111111111111111111"},
			{{Hash: crypto.SHA256}: "2222222222222222222222222222222222222222222222222222222222222222"},
		}}
	}
	return attestation.CollectionAttestation{Type: attestation.MaterialTypeV04, Attestation: b}
}

func materialCVR(atts ...attestation.CollectionAttestation) source.CollectionVerificationResult {
	return source.CollectionVerificationResult{CollectionEnvelope: source.CollectionEnvelope{
		Collection: attestation.Collection{Name: "build", Attestations: atts},
	}}
}

func materialStep(required string) Step {
	return Step{Name: "build", Attestations: []Attestation{{Type: required}}}
}

func TestMaterialV04AnswersAV03PinOnlyWithoutConflicts(t *testing.T) {
	for _, pin := range []string{materialV03, materialV03Witness} {
		r := materialStep(pin).validateAttestations([]source.CollectionVerificationResult{materialCVR(v04Att(false))}, "", nil)
		assert.Len(t, r.Passed, 1, "a v0.4 body with no conflicts did not answer %s", pin)

		r = materialStep(pin).validateAttestations([]source.CollectionVerificationResult{materialCVR(v04Att(true))}, "", nil)
		assert.Empty(t, r.Passed, "a conflicted v0.4 body answered %s", pin)
		require.Len(t, r.Rejected, 1)
		var conflict ErrConflictingMaterial
		require.ErrorAs(t, r.Rejected[0].Reason, &conflict)
		assert.Equal(t, disputedPath, conflict.Path)
		assert.Len(t, conflict.Materials, 2)
	}
}

func TestMaterialV04PinTakesConflictedBodiesAndRefusesV03(t *testing.T) {
	r := materialStep(attestation.MaterialTypeV04).validateAttestations([]source.CollectionVerificationResult{materialCVR(v04Att(true))}, "", nil)
	assert.Len(t, r.Passed, 1, "under a v0.4 pin the section 8.3 rules decide, not the step gate")

	for _, old := range []string{materialV03, materialV03Witness} {
		v03 := attestation.CollectionAttestation{Type: old, Attestation: attestation.NewRawAttestation(old, json.RawMessage(`{"treeSize":1}`))}
		r = materialStep(attestation.MaterialTypeV04).validateAttestations([]source.CollectionVerificationResult{materialCVR(v03)}, "", nil)
		assert.Empty(t, r.Passed, "%s evidence answered a v0.4 pin", old)
		require.NotEmpty(t, r.Rejected)
		var missing ErrMissingAttestation
		assert.ErrorAs(t, r.Rejected[0].Reason, &missing)
	}
}

// A v0.4 body this verifier cannot read conflicts from is refused under a v0.3
// pin rather than assumed clean.
func TestMaterialV04UnreadableConflictsAreRefusedUnderV03(t *testing.T) {
	raw := attestation.CollectionAttestation{
		Type:        attestation.MaterialTypeV04,
		Attestation: attestation.NewRawAttestation(attestation.MaterialTypeV04, json.RawMessage(`{"treeSize":1}`)),
	}
	r := materialStep(materialV03).validateAttestations([]source.CollectionVerificationResult{materialCVR(raw)}, "", nil)
	assert.Empty(t, r.Passed)
	r = materialStep(attestation.MaterialTypeV04).validateAttestations([]source.CollectionVerificationResult{materialCVR(raw)}, "", nil)
	assert.Len(t, r.Passed, 1)
}

const gateReadsV03 = `package gate
deny[msg] {
	not input.steps.build["https://aflock.ai/attestations/material/v0.3"].treeSize == 1
	msg := "the build body is missing or not the one signed"
}`

const gateReadsV04 = `package gate
deny[msg] {
	not input.steps.build["https://aflock.ai/attestations/material/v0.4"].treeSize == 1
	msg := "the build body is missing or not the one signed"
}`

// Both gate modules deny unless the body is present under their key, so a
// pass proves the body was shown, not merely that nothing was.

// materialCrossStepVerify runs build (pinned to v0.4, so a conflicted body
// passes it) -> gate, whose module reads build's evidence through input.steps.
func materialCrossStepVerify(t *testing.T, gateModule string, build attestation.CollectionAttestation) (bool, error) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	verifier := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)
	const gateType = "https://example.com/gate/v1"
	steps := map[string]Step{
		"build": {
			Name:          "build",
			Functionaries: []Functionary{{PublicKeyID: keyID}},
			Attestations:  []Attestation{{Type: attestation.MaterialTypeV04}},
		},
		"gate": {
			Name:             "gate",
			AttestationsFrom: []string{"build"},
			Functionaries:    []Functionary{{PublicKeyID: keyID}},
			Attestations: []Attestation{{
				Type:         gateType,
				RegoPolicies: []RegoPolicy{{Module: []byte(gateModule), Name: "gate.rego"}},
			}},
		},
	}
	cvr := func(name string, atts ...attestation.CollectionAttestation) source.CollectionVerificationResult {
		return source.CollectionVerificationResult{
			Verifiers: []cryptoutil.Verifier{verifier},
			CollectionEnvelope: source.CollectionEnvelope{
				Collection: attestation.Collection{Name: name, Attestations: atts},
				Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
			},
		}
	}
	gate := attestation.CollectionAttestation{Type: gateType, Attestation: attestation.NewRawAttestation(gateType, json.RawMessage(`{}`))}
	src := &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{
		"build": {cvr("build", build)},
		"gate":  {cvr("gate", gate)},
	}}
	p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
	pass, _, err := p.Verify(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:abc"}))
	return pass, err
}

func TestMaterialV04ConflictedBodyIsNotShownUnderAV03Key(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		withLazy(t, lazy)

		pass, err := materialCrossStepVerify(t, gateReadsV03, v04Att(true))
		require.Error(t, err, "lazy=%v: a conflicted v0.4 body was shown to Rego under the v0.3 key", lazy)
		var conflict ErrConflictingMaterial
		assert.ErrorAs(t, err, &conflict, "lazy=%v", lazy)
		assert.False(t, pass)

		pass, err = materialCrossStepVerify(t, gateReadsV03, v04Att(false))
		require.NoError(t, err, "lazy=%v", lazy)
		assert.True(t, pass, "lazy=%v: a clean v0.4 body must read as v0.3 does", lazy)

		pass, err = materialCrossStepVerify(t, gateReadsV04, v04Att(true))
		require.NoError(t, err, "lazy=%v: a module reading only the v0.4 key sees the conflicts it can read", lazy)
		assert.True(t, pass, "lazy=%v", lazy)
	}
}
