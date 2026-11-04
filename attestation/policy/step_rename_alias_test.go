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

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
)

const (
	renameOldType     = "https://aflock.ai/attestations/secretscan/v0.1"
	renameNewType     = "https://aflock.ai/attestations/cred-leak/v0.1"
	renameWitnessType = "https://witness.dev/attestations/secretscan/v0.1"
)

func renameCollection(attType string, body string) source.CollectionVerificationResult {
	return source.CollectionVerificationResult{
		CollectionEnvelope: source.CollectionEnvelope{
			Collection: attestation.Collection{
				Name: "scan",
				Attestations: []attestation.CollectionAttestation{{
					Type:        attType,
					Attestation: attestation.NewRawAttestation(attType, json.RawMessage(body)),
				}},
			},
		},
	}
}

// noFindings denies a body that reports any finding: the secretscan policy
// shape whose silent pass the rename must not cause.
const noFindings = `package secrets
deny[msg] {
	count(input.findings) > 0
	msg := "secrets found"
}`

func renameStep(required string, rego bool) Step {
	att := Attestation{Type: required}
	if rego {
		att.RegoPolicies = []RegoPolicy{{Module: []byte(noFindings), Name: "no-findings.rego"}}
	}
	return Step{Name: "scan", Attestations: []Attestation{att}}
}

// TestRenameAliasMatrix: a step naming any spelling of the renamed type is
// answered by evidence signed under any other spelling (#11397). A policy
// pinning secretscan keeps meaning what it meant, and also accepts the same
// attestation under its new name.
func TestRenameAliasMatrix(t *testing.T) {
	spellings := []string{renameOldType, renameNewType, renameWitnessType}
	for _, required := range spellings {
		for _, signed := range spellings {
			r := renameStep(required, false).validateAttestations(
				[]source.CollectionVerificationResult{renameCollection(signed, `{"findings":[]}`)}, "", nil)
			assert.Len(t, r.Passed, 1, "step %s, evidence %s", required, signed)
		}
	}
}

// TestRenameAliasAdmitsNoOtherType: no type outside the class answers a step
// naming the renamed type, and the renamed type answers no other step.
// cred-leak/v0.2 answers it one way only; step_upgrade_alias_test.go pins that.
func TestRenameAliasAdmitsNoOtherType(t *testing.T) {
	hostile := []string{
		"https://aflock.ai/attestations/secretscan/v0.2",
		"https://witness.dev/attestations/cred-leak/v0.1",
		"https://testifysec.com/attestations/cred-leak/v0.1",
		"https://attacker.example/attestations/cred-leak/v0.1",
		renameNewType + "/",
		renameNewType + "#x",
		" " + renameNewType,
		"https://aflock.ai/attestations/Cred-Leak/v0.1",
		"https://aflock.ai/attestations/credleak/v0.1",
		"https://aflock.ai/attestations/credential-leak/v0.1",
		"https://aflock.ai/attestations/secretscan-scope/v0.1",
		"https://aflock.ai/attestations/command-run/v0.2",
		"https://aflock.ai/attestations/sarif/v0.1",
	}
	for _, h := range hostile {
		for _, member := range []string{renameOldType, renameNewType} {
			r := renameStep(member, false).validateAttestations(
				[]source.CollectionVerificationResult{renameCollection(h, `{"findings":[]}`)}, "", nil)
			assert.Empty(t, r.Passed, "%q answered a step naming %s", h, member)
			r = renameStep(h, false).validateAttestations(
				[]source.CollectionVerificationResult{renameCollection(member, `{"findings":[]}`)}, "", nil)
			assert.Empty(t, r.Passed, "%s answered a step naming %q", member, h)
		}
	}
}

// TestRenameAliasKeepsEveryRequirement: the alias only decides which
// attestations answer a requirement; every one of them is still evaluated.
func TestRenameAliasKeepsEveryRequirement(t *testing.T) {
	dirty := `{"findings":[{"rule":"aws-key"}]}`
	clean := `{"findings":[]}`
	for _, required := range []string{renameOldType, renameNewType} {
		for _, signed := range []string{renameOldType, renameNewType} {
			r := renameStep(required, true).validateAttestations(
				[]source.CollectionVerificationResult{renameCollection(signed, dirty)}, "", nil)
			assert.Empty(t, r.Passed, "a dirty %s body passed a no-findings rule on %s", signed, required)
			r = renameStep(required, true).validateAttestations(
				[]source.CollectionVerificationResult{renameCollection(signed, clean)}, "", nil)
			assert.Len(t, r.Passed, 1, "a clean %s body failed a no-findings rule on %s", signed, required)
		}
	}
	// {old clean, new dirty} in one collection fails: no shadowing (#5747).
	both := renameCollection(renameOldType, clean)
	both.Collection.Attestations = append(both.Collection.Attestations, attestation.CollectionAttestation{
		Type: renameNewType, Attestation: attestation.NewRawAttestation(renameNewType, json.RawMessage(dirty)),
	})
	r := renameStep(renameOldType, true).validateAttestations([]source.CollectionVerificationResult{both}, "", nil)
	assert.Empty(t, r.Passed, "a clean old body shadowed a dirty new one")
}

// TestRenameAliasCrossStepContext: a module keyed on the old type in
// input.steps still sees a body signed under the new type, so its deny rule
// cannot silently pass on an undefined key.
func TestRenameAliasCrossStepContext(t *testing.T) {
	keys := map[string]any{}
	for _, k := range attestation.RenamedSpellings(renameNewType) {
		keys[k] = true
	}
	require.Len(t, keys, 3, "the body is keyed under all three spellings")
	assert.Equal(t, []string{"https://aflock.ai/attestations/git/v0.1"},
		attestation.RenamedSpellings("https://aflock.ai/attestations/git/v0.1"),
		"other types keep the single key they have today")
}

// renameGateDeniesFindings is a downstream module that inspects the upstream
// step's evidence under the old type: the shape that must not be fooled.
const renameGateDeniesFindings = `package gate
deny[msg] {
	count(input.steps.scan["https://aflock.ai/attestations/secretscan/v0.1"].findings) > 0
	msg := "upstream scan reported findings"
}`

// renameCrossStepVerify runs a two-step policy: "scan" only requires a
// cred-leak attestation to be present, and "gate" reads scan's evidence
// through input.steps and denies on findings. scanBodies are the attestations
// in scan's one collection, as {type, body} pairs.
func renameCrossStepVerify(t *testing.T, scanBodies ...[2]string) (bool, error) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	verifier := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)
	const gateType = "https://example.com/gate/v1"
	steps := map[string]Step{
		"scan": {
			Name:          "scan",
			Functionaries: []Functionary{{PublicKeyID: keyID}},
			Attestations:  []Attestation{{Type: renameNewType}},
		},
		"gate": {
			Name:             "gate",
			AttestationsFrom: []string{"scan"},
			Functionaries:    []Functionary{{PublicKeyID: keyID}},
			Attestations: []Attestation{{
				Type:         gateType,
				RegoPolicies: []RegoPolicy{{Module: []byte(renameGateDeniesFindings), Name: "gate.rego"}},
			}},
		},
	}
	atts := make([]attestation.CollectionAttestation, 0, len(scanBodies))
	for _, b := range scanBodies {
		atts = append(atts, attestation.CollectionAttestation{
			Type: b[0], Attestation: attestation.NewRawAttestation(b[0], json.RawMessage(b[1])),
		})
	}
	cvr := func(name string, atts []attestation.CollectionAttestation) source.CollectionVerificationResult {
		return source.CollectionVerificationResult{
			Verifiers: []cryptoutil.Verifier{verifier},
			CollectionEnvelope: source.CollectionEnvelope{
				Collection: attestation.Collection{Name: name, Attestations: atts},
				Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
			},
		}
	}
	gate := []attestation.CollectionAttestation{{
		Type: gateType, Attestation: attestation.NewRawAttestation(gateType, json.RawMessage(`{}`)),
	}}
	src := &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{
		"scan": {cvr("scan", atts)},
		"gate": {cvr("gate", gate)},
	}}
	p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
	pass, _, err := p.Verify(context.Background(),
		WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:abc"}))
	return pass, err
}

// TestRenameAliasCrossStepRefusesConflictingBodies: one collection carrying a
// clean and a dirty body under two spellings of the renamed type cannot pass
// a downstream gate by showing it only the clean one. Before the fix the
// clean body filled every alias key and the gate passed; now verification
// refuses the evidence as ambiguous, in either order and for the witness.dev
// spelling too. Identical bodies are not ambiguous, and single bodies keep
// their plain verdicts. (Two different bodies of ONE spelling are refused the
// same way: TestCrossStepSameTypeBodiesCannotShadow, #12402.)
func TestRenameAliasCrossStepRefusesConflictingBodies(t *testing.T) {
	clean := `{"findings":[]}`
	dirty := `{"findings":[{"rule":"aws-key"}]}`
	ambiguous := []struct {
		name   string
		bodies [][2]string
	}{
		{"clean cred-leak, then dirty secretscan", [][2]string{{renameNewType, clean}, {renameOldType, dirty}}},
		{"dirty secretscan, then clean cred-leak", [][2]string{{renameOldType, dirty}, {renameNewType, clean}}},
		{"clean witness spelling, dirty cred-leak", [][2]string{{renameWitnessType, clean}, {renameNewType, dirty}}},
	}
	for _, tc := range ambiguous {
		t.Run(tc.name, func(t *testing.T) {
			pass, err := renameCrossStepVerify(t, tc.bodies...)
			require.Error(t, err, "ambiguous evidence must be refused, not evaluated")
			assert.Contains(t, err.Error(), "ambiguous")
			assert.False(t, pass)
		})
	}

	t.Run("identical bodies under two spellings pass", func(t *testing.T) {
		pass, err := renameCrossStepVerify(t, [2]string{renameNewType, clean}, [2]string{renameOldType, clean})
		require.NoError(t, err)
		assert.True(t, pass)
	})
	t.Run("a single clean cred-leak body passes the gate", func(t *testing.T) {
		pass, err := renameCrossStepVerify(t, [2]string{renameNewType, clean})
		require.NoError(t, err)
		assert.True(t, pass)
	})
	t.Run("a single dirty cred-leak body fails the gate keyed on secretscan", func(t *testing.T) {
		pass, err := renameCrossStepVerify(t, [2]string{renameNewType, dirty})
		require.NoError(t, err)
		assert.False(t, pass)
	})
}
