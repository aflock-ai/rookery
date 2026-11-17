// jade:ring local

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// An artifactsFrom chain whose upstream carries a tampered trace companion is
// rejected at the gate: the upstream never reaches Passed, so the chain the
// downstream step reads is unsatisfied. The honest twin passes the same chain.
func TestArtifactChainWithTamperedTraceCompanionIsRejectedAtTheGate(t *testing.T) {
	good, gd := companionFor("/usr/bin/cc", "/etc/hostname")
	bad := bytes.Clone(good)
	bad[len(bad)/2] ^= 0xff
	libDigest := digest("aa")

	for _, lazy := range []bool{false, true} {
		for _, tamper := range []bool{false, true} {
			t.Run(fmt.Sprintf("lazy=%v/tamper=%v", lazy, tamper), func(t *testing.T) {
				withLazy(t, lazy)
				verifier, keyID := earlyExitVerifier(t)
				down := artifactCollection(verifier, "build-v1", "build",
					[]attestation.Attestor{materialAttestor(map[string]cryptoutil.DigestSet{"libshared.so": libDigest})}, "")
				up := artifactCollection(verifier, "source-v1", "source",
					[]attestation.Attestor{productAttestor(map[string]cryptoutil.DigestSet{"libshared.so": libDigest})}, "")
				up.Collection.Attestations = append(up.Collection.Attestations,
					attestation.CollectionAttestation{Type: fakeTraceType, Attestation: &fakeTrace{Digest: gd}})
				companion := good
				if tamper {
					companion = bad
				}
				src := &reachableSource{byDigest: map[string][]source.CollectionVerificationResult{"sha256:binary": {down, up}}}
				pass, results, err := artifactChainPolicy(keyID).Verify(t.Context(),
					WithVerifiedSource(src),
					WithSubjectDigests([]string{"sha256:binary"}),
					WithTraceLookup(func(d string) ([]byte, bool) {
						if d == gd {
							return companion, true
						}
						return nil, false
					}),
				)
				require.NoError(t, err)
				if !tamper {
					require.True(t, pass, "%+v", results["source"].Rejected)
					require.Len(t, results["source"].Passed, 1)
					require.Len(t, results["build"].Passed, 1)
					return
				}
				require.False(t, pass)
				require.Empty(t, results["source"].Passed, "the tampered upstream is not a passed collection")
				mismatched := 0
				for _, r := range results["source"].Rejected {
					if errors.Is(r.Reason, attestation.ErrTraceMismatch) {
						mismatched++
					}
				}
				require.Equal(t, 1, mismatched, "the upstream is rejected for its companion: %+v", results["source"].Rejected)
				require.Empty(t, results["build"].Passed, "the chain is unsatisfied without it")
			})
		}
	}
}
