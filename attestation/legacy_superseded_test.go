// jade:ring local

package attestation

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	commandRunV02 = "https://aflock.ai/attestations/command-run/v0.2"
	commandRunV03 = "https://aflock.ai/attestations/command-run/v0.3"
)

// A policy pinned at command-run/v0.2 must find a v0.3 skeleton, and a policy
// written for v0.3 must find an inline v0.2: the two carry the same document.
func TestCommandRunV02AndV03ReadAsEachOther(t *testing.T) {
	require.ElementsMatch(t, []string{commandRunV02, commandRunV03}, EquivalentTypes(commandRunV02))
	require.ElementsMatch(t, []string{commandRunV03, commandRunV02}, EquivalentTypes(commandRunV03))
	require.Equal(t, commandRunV02, EquivalentTypes(commandRunV02)[0], "the type asked about comes first")
	require.Equal(t, commandRunV03, EquivalentTypes(commandRunV03)[0])
	require.ElementsMatch(t, []string{commandRunV02, commandRunV03}, ExpandRenamedTypes([]string{commandRunV02}),
		"a search for v0.2 must also return v0.3 collections")
}

// Decoding picks the factory by the type that was signed. If v0.3 resolved to
// v0.2 here, a skeleton would be decoded as a full document.
func TestSupersededTypesAreNotResolvedAsAliases(t *testing.T) {
	require.Equal(t, commandRunV03, ResolveLegacyType(commandRunV03))
	require.Equal(t, commandRunV02, ResolveLegacyType(commandRunV02))
}

func TestSupersessionLeavesOtherTypesAlone(t *testing.T) {
	for _, uri := range []string{
		"https://aflock.ai/attestations/command-run/v0.1",
		"https://aflock.ai/attestations/material/v0.3",
		"https://aflock.ai/attestations/git/v0.1",
		"https://aflock.ai/attestations/command-run/v0.4",
	} {
		for _, member := range EquivalentTypes(uri) {
			require.NotEqual(t, commandRunV03, member, "%s must not read as command-run/v0.3", uri)
		}
	}
}
