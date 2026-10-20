// jade:ring local

package attestation

import (
	"testing"

	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	oldSecretscanType     = "https://aflock.ai/attestations/secretscan/v0.1"
	newCredLeakType       = "https://aflock.ai/attestations/cred-leak/v0.1"
	witnessSecretscanType = "https://witness.dev/attestations/secretscan/v0.1"
)

// hostileRenameTypes are strings that must NOT join the renamed class:
// other versions, origins, case, punctuation, near-miss names and unrelated
// types (docs/design/rename-secretscan-to-cred-leak.md section 4.10).
// cred-leak/v0.2 is not here: it reads as the class one way only, which
// upgrade_alias_test.go pins (docs/design/planned/secretscan-finding-redaction.md).
var hostileRenameTypes = []string{
	"https://aflock.ai/attestations/secretscan/v0.2",
	"https://witness.dev/attestations/cred-leak/v0.1",
	"https://testifysec.com/attestations/cred-leak/v0.1",
	"https://attacker.example/attestations/cred-leak/v0.1",
	newCredLeakType + "/",
	newCredLeakType + "#x",
	" " + newCredLeakType,
	"https://aflock.ai/attestations/Cred-Leak/v0.1",
	"https://aflock.ai/attestations/credleak/v0.1",
	"https://aflock.ai/attestations/credential-leak/v0.1",
	"https://aflock.ai/attestations/secretscan-scope/v0.1",
	"https://aflock.ai/attestations/command-run/v0.2",
	"https://aflock.ai/attestations/sarif/v0.1",
	"",
}

func TestRenamedTypesIsExactlyOnePair(t *testing.T) {
	assert.Equal(t, map[string]string{oldSecretscanType: newCredLeakType}, renamedTypes)
}

func TestEquivalentTypesGolden(t *testing.T) {
	class := []string{newCredLeakType, oldSecretscanType, witnessSecretscanType}
	for _, spelling := range class {
		got := EquivalentTypes(spelling)
		assert.Equal(t, spelling, got[0], "the queried spelling comes first")
		assert.ElementsMatch(t, class, got, spelling)
		assert.Equal(t, newCredLeakType, ResolveLegacyType(spelling), spelling)
	}
	// A witness.dev pair keeps exactly the class it had before the rename.
	assert.ElementsMatch(t, []string{
		"https://aflock.ai/attestations/git/v0.1", "https://witness.dev/attestations/git/v0.1",
	}, EquivalentTypes("https://aflock.ai/attestations/git/v0.1"))
	assert.Equal(t, "https://aflock.ai/attestations/git/v0.1",
		ResolveLegacyType("https://witness.dev/attestations/git/v0.1"))
}

func TestRenameAliasAdmitsNoOtherType(t *testing.T) {
	renamed := EquivalentTypes(newCredLeakType)
	for _, hostile := range hostileRenameTypes {
		// Some of these keep their own witness.dev partner; none may reach
		// the renamed class.
		for _, member := range EquivalentTypes(hostile) {
			assert.NotContains(t, renamed, member, "%q joined the renamed class via %q", hostile, member)
		}
		if _, paired := supersededTypes[hostile]; !paired {
			assert.Equal(t, []string{hostile}, RenamedSpellings(hostile), "%q joined the renamed class", hostile)
		}
		assert.NotEqual(t, newCredLeakType, ResolveLegacyType(hostile), "%q resolved to cred-leak", hostile)
	}
}

func TestEveryOtherLegacyTypeKeepsItsClass(t *testing.T) {
	for legacy, current := range legacyAliases {
		if legacy == witnessSecretscanType {
			continue
		}
		assert.Equal(t, current, ResolveLegacyType(legacy), legacy)
		assert.ElementsMatch(t, []string{legacy, current}, EquivalentTypes(legacy), legacy)
		assert.Equal(t, []string{legacy}, RenamedSpellings(legacy), "%q is not renamed", legacy)
		assert.Equal(t, LegacyAlternate(legacy), EquivalentTypes(legacy)[1], legacy)
	}
}

func TestExpandRenamedTypes(t *testing.T) {
	got := ExpandRenamedTypes([]string{oldSecretscanType, "https://example.com/x/v1", newCredLeakType})
	assert.Equal(t, oldSecretscanType, got[0])
	assert.ElementsMatch(t, []string{oldSecretscanType, newCredLeakType, witnessSecretscanType, "https://example.com/x/v1",
		upgradedCredLeakType}, got,
		"every spelling of the renamed type once, its one-way upgrade (upgrade_alias_test.go), and nothing else")
	// A witness.dev pair passes through exactly as before the rename.
	assert.Equal(t, []string{"https://witness.dev/attestations/git/v0.1"},
		ExpandRenamedTypes([]string{"https://witness.dev/attestations/git/v0.1"}))
}

type renameFakeAttestor struct{ typ string }

func (f *renameFakeAttestor) Name() string                     { return "rename-fake" }
func (f *renameFakeAttestor) Type() string                     { return f.typ }
func (f *renameFakeAttestor) RunType() RunType                 { return PostProductRunType }
func (f *renameFakeAttestor) Attest(*AttestationContext) error { return nil }
func (f *renameFakeAttestor) Schema() *jsonschema.Schema       { return nil }

// TestFactoryResolvesEverySpelling: decoding works for all three spellings
// whether the attestor still registers the old type or has flipped to the
// new one, and RegisterLegacyAliases leaves no member without a factory.
func TestFactoryResolvesEverySpelling(t *testing.T) {
	for _, registered := range []string{oldSecretscanType, newCredLeakType} {
		t.Run(registered, func(t *testing.T) {
			saved := attestationsByType
			t.Cleanup(func() { attestationsByType = saved })
			attestationsByType = map[string]registry.Entry[Attestor]{}
			for k, v := range saved {
				attestationsByType[k] = v
			}
			for _, member := range EquivalentTypes(newCredLeakType) {
				delete(attestationsByType, member)
			}
			attestationsByType[registered] = registry.Entry[Attestor]{Factory: func() Attestor { return &renameFakeAttestor{typ: registered} }}

			for _, spelling := range EquivalentTypes(newCredLeakType) {
				f, ok := FactoryByType(spelling)
				require.True(t, ok, "no factory for %q", spelling)
				assert.Equal(t, registered, f().Type())
			}
			RegisterLegacyAliases()
			for _, spelling := range EquivalentTypes(newCredLeakType) {
				_, ok := attestationsByType[spelling]
				assert.True(t, ok, "RegisterLegacyAliases orphaned %q", spelling)
			}
			for _, hostile := range hostileRenameTypes {
				_, ok := FactoryByType(hostile)
				assert.False(t, ok, "%q decoded as the renamed attestor", hostile)
			}
		})
	}
}
