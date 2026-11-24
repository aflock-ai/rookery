// jade:ring local

package attestation

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cred-leak/v0.2 is the secretscan predicate that carries no confirmable
// digest of a secret (#14387, docs/design/planned/secretscan-finding-redaction.md
// sections 6 and 9). A policy pinned to any v0.1 spelling reads it; a policy
// pinned to v0.2 never reads v0.1, because that pin is how an author asks for
// evidence that cannot confirm a secret.
const upgradedCredLeakType = "https://aflock.ai/attestations/cred-leak/v0.2"

var credLeakV01Class = []string{newCredLeakType, oldSecretscanType, witnessSecretscanType}

func TestUpgradedTypesTable(t *testing.T) {
	assert.Equal(t, map[string]string{
		newCredLeakType: upgradedCredLeakType,
		materialV03Type: MaterialTypeV04,
	}, upgradedTypes)
}

// material/v0.4 is material/v0.3 plus signed read conflicts (#13477, design
// docs/design/planned/trace-material-read-conflicts.md section 9). It answers
// a step naming any v0.3 spelling; v0.3 never answers a step naming v0.4.
const materialV03Type = "https://aflock.ai/attestations/material/v0.3"

var materialV03Class = []string{materialV03Type, "https://witness.dev/attestations/material/v0.3"}

func TestMaterialV04UpgradesV03OneWay(t *testing.T) {
	got := EquivalentTypes(MaterialTypeV04)
	assert.Equal(t, MaterialTypeV04, got[0])
	assert.ElementsMatch(t, append([]string{MaterialTypeV04}, materialV03Class...), got)
	assert.Equal(t, got, RenamedSpellings(MaterialTypeV04))
	for _, old := range materialV03Class {
		assert.Equal(t, materialV03Type, TypeClass(old), old)
		assert.NotContains(t, EquivalentTypes(old), MaterialTypeV04, old)
		assert.NotContains(t, RenamedSpellings(old), MaterialTypeV04, old)
		assert.Contains(t, ExpandRenamedTypes([]string{old}), MaterialTypeV04, old)
	}
	assert.Equal(t, materialV03Type, TypeClass(MaterialTypeV04))
	assert.Equal(t, []string{MaterialTypeV04}, ExpandRenamedTypes([]string{MaterialTypeV04}))
	for _, other := range []string{"https://aflock.ai/attestations/material/v0.1", "https://witness.dev/attestations/material/v0.1"} {
		assert.NotContains(t, EquivalentTypes(other), MaterialTypeV04, other)
		assert.NotContains(t, ExpandRenamedTypes([]string{other}), MaterialTypeV04, other)
	}
}

func TestUpgradedTypeReadsAsTheOldClassOneWay(t *testing.T) {
	got := EquivalentTypes(upgradedCredLeakType)
	assert.Equal(t, upgradedCredLeakType, got[0], "the queried spelling comes first")
	assert.ElementsMatch(t, append([]string{upgradedCredLeakType}, credLeakV01Class...), got,
		"v0.2 evidence answers a step naming any v0.1 spelling")
	assert.Equal(t, got, RenamedSpellings(upgradedCredLeakType),
		"a v0.2 body is keyed under every v0.1 spelling in the cross-step context")
	assert.Equal(t, upgradedCredLeakType, ResolveLegacyType(upgradedCredLeakType), "v0.2 resolves to itself")

	for _, old := range credLeakV01Class {
		assert.NotContains(t, EquivalentTypes(old), upgradedCredLeakType, "v0.1 evidence must not answer a v0.2 step (%s)", old)
		assert.NotContains(t, RenamedSpellings(old), upgradedCredLeakType, "a v0.1 body must not sit under the v0.2 key (%s)", old)
	}
}

// TestExpandRenamedTypesFetchesTheUpgrade: ExpandRenamedTypes widens the
// type filter a source queries with, which runs the other way round: a step
// naming v0.1 must fetch v0.2 rows, or it can never see them; a step naming
// v0.2 fetches only v0.2.
func TestExpandRenamedTypesFetchesTheUpgrade(t *testing.T) {
	for _, old := range credLeakV01Class {
		got := ExpandRenamedTypes([]string{old})
		assert.Equal(t, old, got[0])
		assert.ElementsMatch(t, append([]string{upgradedCredLeakType}, credLeakV01Class...), got, old)
	}
	assert.Equal(t, []string{upgradedCredLeakType}, ExpandRenamedTypes([]string{upgradedCredLeakType}))
}

func TestTypeClassJoinsTheUpgrade(t *testing.T) {
	for _, member := range append([]string{upgradedCredLeakType}, credLeakV01Class...) {
		assert.Equal(t, newCredLeakType, TypeClass(member), member)
	}
	assert.Equal(t, "https://aflock.ai/attestations/git/v0.1", TypeClass("https://witness.dev/attestations/git/v0.1"))
	assert.Equal(t, "https://example.com/x/v1", TypeClass("https://example.com/x/v1"))
}

// hostileUpgradeTypes must not join cred-leak/v0.2 in either direction.
var hostileUpgradeTypes = []string{
	"https://aflock.ai/attestations/secretscan/v0.2",
	"https://witness.dev/attestations/cred-leak/v0.2",
	"https://aflock.ai/attestations/cred-leak/v0.3",
	"https://aflock.ai/attestations/cred-leak/v0.20",
	upgradedCredLeakType + "/",
	" " + upgradedCredLeakType,
	"https://aflock.ai/attestations/Cred-Leak/v0.2",
	"https://attacker.example/attestations/cred-leak/v0.2",
	"https://aflock.ai/attestations/command-run/v0.3",
	"",
}

func TestUpgradeAdmitsNoOtherType(t *testing.T) {
	upgraded := EquivalentTypes(upgradedCredLeakType)
	for _, hostile := range hostileUpgradeTypes {
		for _, member := range EquivalentTypes(hostile) {
			assert.NotContains(t, upgraded, member, "%q joined cred-leak/v0.2 via %q", hostile, member)
		}
		assert.NotContains(t, ExpandRenamedTypes([]string{hostile}), upgradedCredLeakType, hostile)
		assert.NotEqual(t, newCredLeakType, TypeClass(hostile), hostile)
	}
}

// TestFactoryDecodesTheUpgradeThroughTheOldType: until the attestor registers
// v0.2 itself, a v0.2 body decodes with the factory registered for v0.1 (the
// body is the same struct until the emitter lane changes it). A v0.1 body is
// never decoded by a v0.2-only factory.
func TestFactoryDecodesTheUpgradeThroughTheOldType(t *testing.T) {
	saved := attestationsByType
	t.Cleanup(func() { attestationsByType = saved })
	attestationsByType = map[string]registry.Entry[Attestor]{}
	for k, v := range saved {
		attestationsByType[k] = v
	}
	for _, member := range EquivalentTypes(upgradedCredLeakType) {
		delete(attestationsByType, member)
	}

	attestationsByType[oldSecretscanType] = registry.Entry[Attestor]{Factory: func() Attestor { return &renameFakeAttestor{typ: oldSecretscanType} }}
	f, ok := FactoryByType(upgradedCredLeakType)
	require.True(t, ok, "no factory for cred-leak/v0.2 while v0.1 is registered")
	assert.Equal(t, oldSecretscanType, f().Type())

	delete(attestationsByType, oldSecretscanType)
	attestationsByType[upgradedCredLeakType] = registry.Entry[Attestor]{Factory: func() Attestor { return &renameFakeAttestor{typ: upgradedCredLeakType} }}
	for _, old := range credLeakV01Class {
		_, ok := FactoryByType(old)
		assert.False(t, ok, "%s decoded with the v0.2 factory", old)
	}
}
