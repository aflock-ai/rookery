// jade:ring local

package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation/source"
)

// upgradeNewType is the secretscan predicate with no confirmable digest of a
// secret (#14387, docs/design/planned/secretscan-finding-redaction.md section 6).
const upgradeNewType = "https://aflock.ai/attestations/cred-leak/v0.2"

// TestUpgradeAliasIsOneWay: a step naming any v0.1 spelling is answered by
// v0.2 evidence, and a step naming v0.2 is answered by no v0.1 evidence.
func TestUpgradeAliasIsOneWay(t *testing.T) {
	for _, old := range []string{renameOldType, renameNewType, renameWitnessType} {
		r := renameStep(old, false).validateAttestations(
			[]source.CollectionVerificationResult{renameCollection(upgradeNewType, `{"findings":[]}`)}, "", nil)
		assert.Len(t, r.Passed, 1, "v0.2 evidence did not answer a step naming %s", old)

		r = renameStep(upgradeNewType, false).validateAttestations(
			[]source.CollectionVerificationResult{renameCollection(old, `{"findings":[]}`)}, "", nil)
		assert.Empty(t, r.Passed, "%s evidence answered a step naming v0.2", old)
		require.NotEmpty(t, r.Rejected)
		var missing ErrMissingAttestation
		assert.ErrorAs(t, r.Rejected[0].Reason, &missing)
	}
}

// TestUpgradeAliasKeepsEveryRequirement: the v0.1 pin still evaluates the v0.2
// body; only which attestation answers changed.
func TestUpgradeAliasKeepsEveryRequirement(t *testing.T) {
	for _, old := range []string{renameOldType, renameNewType} {
		r := renameStep(old, true).validateAttestations(
			[]source.CollectionVerificationResult{renameCollection(upgradeNewType, `{"findings":[{"ruleId":"aws"}]}`)}, "", nil)
		assert.Empty(t, r.Passed, "a dirty v0.2 body passed a no-findings rule on %s", old)
		r = renameStep(old, true).validateAttestations(
			[]source.CollectionVerificationResult{renameCollection(upgradeNewType, `{"findings":[]}`)}, "", nil)
		assert.Len(t, r.Passed, 1, "a clean v0.2 body failed a no-findings rule on %s", old)
	}
}

// TestUpgradeAliasCrossStep: a downstream module keyed on secretscan/v0.1 sees
// a v0.2 body, and a collection carrying a v0.1 and a v0.2 body that differ is
// refused as ambiguous rather than shown to the module as either one.
func TestUpgradeAliasCrossStep(t *testing.T) {
	clean := `{"findings":[]}`
	dirty := `{"findings":[{"ruleId":"aws"}]}`

	pass, err := renameCrossStepVerify(t, [2]string{upgradeNewType, dirty})
	require.NoError(t, err)
	assert.False(t, pass, "a dirty v0.2 body passed a gate keyed on secretscan/v0.1")

	pass, err = renameCrossStepVerify(t, [2]string{upgradeNewType, clean})
	require.NoError(t, err)
	assert.True(t, pass)

	for _, bodies := range [][][2]string{
		{{upgradeNewType, clean}, {renameOldType, dirty}},
		{{renameOldType, dirty}, {upgradeNewType, clean}},
		{{renameNewType, clean}, {upgradeNewType, dirty}},
	} {
		pass, err := renameCrossStepVerify(t, bodies...)
		require.Error(t, err, "%v must be refused as ambiguous", bodies)
		assert.Contains(t, err.Error(), "ambiguous")
		assert.False(t, pass)
	}
}
