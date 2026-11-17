// jade:ring local

package policy

import (
	"bytes"
	"context"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// With the page-fault switch off, the three in-package chain reader sites
// (hydrateDownstreamMaterials, the upstream compare in verifyCollectionArtifacts,
// and producedAConsumedFile in chain_reach.go) must behave as they did before
// chainCollection existed: hydrate the retained companion again and re-run the
// skeleton check, so a retained companion that does not match its skeleton is
// refused. A counting hydrator proves each site hydrates (the counter moves), and
// a forged companion proves each re-runs the check. Each assertion is attributed
// to one site by giving only that site's collection a skeleton. With the switch
// on the same sites must not hydrate (the control). The cilock/cli sites call
// the exported ChainCollection, which the real-decoder test there holds.

type flagOffFixture struct {
	good, bad []byte
	digest    string
	keyID     string
	libDigest cryptoutil.DigestSet
	vo        *verifyOptions
}

func newFlagOffFixture(t *testing.T) flagOffFixture {
	t.Helper()
	body, d := kvCompanion("a")
	bad := bytes.Clone(body)
	bad[len(bad)/2] ^= 1
	_, keyID := earlyExitVerifier(t)
	return flagOffFixture{good: body, bad: bad, digest: d, keyID: keyID, libDigest: digest("aa"), vo: &verifyOptions{}}
}

// downstream consumes libshared.so; withSkeleton adds a counting skeleton.
func (f flagOffFixture) downstream(t *testing.T, withSkeleton bool, companion []byte) PassedCollection {
	verifier, _ := earlyExitVerifier(t)
	atts := []attestation.Attestor{materialAttestor(map[string]cryptoutil.DigestSet{"libshared.so": f.libDigest})}
	if withSkeleton {
		atts = append(atts, &kvTypedSkeleton{Digest: f.digest})
	}
	pc := PassedCollection{Collection: artifactCollection(verifier, "build-v1", "build", atts, "")}
	if withSkeleton {
		pc.traces = forgeVerifiedTraces(map[string][]byte{f.digest: companion})
	}
	return pc
}

// upstream produces libshared.so.
func (f flagOffFixture) upstream(t *testing.T, withSkeleton bool, companion []byte) PassedCollection {
	verifier, _ := earlyExitVerifier(t)
	atts := []attestation.Attestor{productAttestor(map[string]cryptoutil.DigestSet{"libshared.so": f.libDigest})}
	if withSkeleton {
		atts = append(atts, &kvTypedSkeleton{Digest: f.digest})
	}
	pc := PassedCollection{Collection: artifactCollection(verifier, "source-v1", "source", atts, "")}
	if withSkeleton {
		pc.traces = forgeVerifiedTraces(map[string][]byte{f.digest: companion})
	}
	return pc
}

type flagOffSite struct {
	name string
	// run calls the site with a skeleton only on the collection that site reads,
	// and returns whether the site accepted it.
	run func(t *testing.T, f flagOffFixture, companion []byte) bool
}

func flagOffSites() []flagOffSite {
	build := Step{Name: "build", ArtifactsFrom: []string{"source"}}
	return []flagOffSite{
		{"hydrateDownstreamMaterials", func(t *testing.T, f flagOffFixture, companion []byte) bool {
			_, _, err := hydrateDownstreamMaterials(f.vo, build, f.downstream(t, true, companion))
			return err == nil
		}},
		{"verifyCollectionArtifacts upstream compare", func(t *testing.T, f flagOffFixture, companion []byte) bool {
			err := verifyCollectionArtifacts(context.Background(), f.vo, build, f.downstream(t, false, nil),
				map[string]StepResult{"source": {Passed: []PassedCollection{f.upstream(t, true, companion)}}})
			return err == nil
		}},
		{"producedAConsumedFile", func(t *testing.T, f flagOffFixture, companion []byte) bool {
			return producedAConsumedFile(f.vo, build, f.downstream(t, false, nil), f.upstream(t, true, companion))
		}},
	}
}

func TestFlagOffChainSitesHydrateAndRecheckTheSkeleton(t *testing.T) {
	for _, site := range flagOffSites() {
		t.Run(site.name, func(t *testing.T) {
			f := newFlagOffFixture(t)

			withLazy(t, false)
			kvTypedHydrations.Store(0)
			require.True(t, site.run(t, f, f.good), "an honest retained companion is accepted")
			require.Positive(t, kvTypedHydrations.Load(), "flag off: the site hydrates the companion again, as before chainCollection")

			require.False(t, site.run(t, f, f.bad), "flag off: a retained companion that does not match its skeleton is refused, as before")

			withLazy(t, true)
			kvTypedHydrations.Store(0)
			require.True(t, site.run(t, f, f.good))
			require.Zero(t, kvTypedHydrations.Load(), "control, flag on: the site reads the signed collection and does not hydrate")
		})
	}
}
