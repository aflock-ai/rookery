// jade:ring local

package policy

import (
	"context"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

func withLazy(t *testing.T, on bool) {
	t.Helper()
	lazyInputEnabled.Store(on)
	t.Cleanup(func() { lazyInputEnabled.Store(false) })
}

func skeletonCVR(t *testing.T, digest string, withPayload bool) source.CollectionVerificationResult {
	t.Helper()
	cvr, _ := tgLazyCollection(t, []string{digest}, withPayload)
	cvr.Reference = "ref"
	return cvr
}

// A skeleton collection handed to the chain readers with no companions (the
// shape checkFunctionaries builds, and a nil traces map) is refused by
// chainCollection and by hydratedCollection, with the same error text and the
// same typed cause.
func TestChainCollectionRefusesWhatHydratedCollectionRefuses(t *testing.T) {
	_, d := companionFor("/usr/bin/cc")
	for _, lazy := range []bool{false, true} {
		for _, payload := range []bool{false, true} {
			t.Run(fmt.Sprintf("lazy=%v/payload=%v", lazy, payload), func(t *testing.T) {
				withLazy(t, lazy)
				cvr := skeletonCVR(t, d, payload)

				pcs := map[string]PassedCollection{"nil traces": {Collection: cvr}}
				if payload {
					pc := PassedCollection{Collection: compactPassed(cvr), rawPayload: cvr.Envelope.Payload}
					pcs["compacted, nil traces"] = pc
				}
				_, keyID := tgVerifier(t)
				step := Step{Name: "build", Functionaries: []Functionary{{PublicKeyID: keyID}}}
				res := step.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{cvr}, nil)
				for _, p := range res.Passed {
					pcs["checkFunctionaries"] = p
				}
				for name, pc := range pcs {
					_, cerr := pc.chainCollection()
					_, herr := pc.hydratedCollection()
					_, perr := pc.ChainCollection()
					require.Error(t, cerr, name)
					require.Error(t, herr, name)
					require.ErrorIs(t, cerr, attestation.ErrTraceNotResolved, name)
					require.ErrorIs(t, herr, attestation.ErrTraceNotResolved, name)
					require.Equal(t, herr.Error(), cerr.Error(), "%s: the chain reader's refusal text is the hydration refusal's", name)
					require.Equal(t, cerr.Error(), perr.Error(), name)

					_, _, merr := hydrateDownstreamMaterials(&verifyOptions{}, Step{Name: "build"}, pc)
					require.ErrorAs(t, merr, new(ErrVerifyArtifactsFailed), name)
					require.Contains(t, merr.Error(), "no companion with digest", name)
					require.False(t, producedAConsumedFile(&verifyOptions{}, Step{Name: "build"}, pc, pc), name)
				}
			})
		}
	}
}

// A gate-passed collection whose retained companions are not the ones a
// swapped-in skeleton names is refused at the chain readers, and what they hand
// back tells them from hydratedCollection: the signed skeleton with the switch
// on, the hydrated trace with it off.
func TestChainCollectionRefusesCompanionOfADifferentSkeleton(t *testing.T) {
	good, gd := companionFor("/usr/bin/cc", "/etc/hostname")
	_, od := companionFor("/usr/bin/cc", "/etc/shadow")
	for _, lazy := range []bool{false, true} {
		for _, payload := range []bool{false, true} {
			t.Run(fmt.Sprintf("lazy=%v/payload=%v", lazy, payload), func(t *testing.T) {
				withLazy(t, lazy)
				cvr, keyID := tgLazyCollection(t, []string{gd}, payload)
				pass, results, err := verifyTraceCollection(cvr, keyID, fakeTraceType, WithTraceLookup(func(d string) ([]byte, bool) {
					if d == gd {
						return good, true
					}
					return nil, false
				}))
				require.NoError(t, err)
				require.True(t, pass)
				honest := results["build"].Passed[0]
				honest.Collection.Reference = "ref"

				c, err := honest.chainCollection()
				require.NoError(t, err, "the collection the gate passed reads through the chain reader")
				require.Len(t, c.Attestations, 1)
				_, isSkeleton := c.Attestations[0].Attestation.(attestation.TraceHydrator)
				require.Equal(t, lazy, isSkeleton, "switch on: the signed skeleton, no hydration; switch off: what hydratedCollection returns")
				h, err := honest.hydratedCollection()
				require.NoError(t, err)
				_, hSkeleton := h.Attestations[0].Attestation.(attestation.TraceHydrator)
				require.False(t, hSkeleton, "hydratedCollection always resolves the skeleton")

				swapped, _ := tgLazyCollection(t, []string{od}, payload)
				swapped.Reference = "ref"
				pc := PassedCollection{Collection: swapped, traces: honest.traces}
				if payload {
					pc = PassedCollection{Collection: compactPassed(swapped), rawPayload: swapped.Envelope.Payload, traces: honest.traces}
				}
				_, err = pc.chainCollection()
				require.ErrorIs(t, err, attestation.ErrTraceNotResolved)
				_, herr := pc.hydratedCollection()
				require.Equal(t, herr.Error(), err.Error())
				require.False(t, producedAConsumedFile(&verifyOptions{}, Step{Name: "build"}, pc, pc))
			})
		}
	}
}

// chainCollection with the switch off is hydratedCollection; with it on it must
// refuse and accept as the switch-off reader does, except for a retained
// companion that does not match its skeleton (presence only: the gate checked
// the bytes). That difference is asserted, not hidden.
func TestChainCollectionLazySwitchDifferential(t *testing.T) {
	good, gd := companionFor("/usr/bin/cc", "/etc/hostname")
	other, od := companionFor("/usr/bin/cc", "/etc/shadow")
	garbage := []byte("not a json document")
	rd := lvDigest(garbage)
	defer lazyInputEnabled.Store(false)
	loose := 0

	for _, tc := range tgLazyCases() {
		for _, withPayload := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/payload=%v", tc.name, withPayload), func(t *testing.T) {
				digests := tc.digests(gd, od)
				for i, d := range digests {
					if d == "" {
						digests[i] = rd
					}
				}
				bodies := tc.bodies(good, other, garbage, gd, od, rd)
				cvr, _ := tgLazyCollection(t, digests, withPayload)

				read := func(on bool) (tgOutcome, error, error) {
					lazyInputEnabled.Store(on)
					defer lazyInputEnabled.Store(false)
					pc := PassedCollection{Collection: cvr, traces: forgeVerifiedTraces(bodies)}
					pc.Collection.Reference = "ref"
					o := tgOutcome{}
					_, herr := pc.hydratedCollection()
					_, err := pc.chainCollection()
					if err != nil {
						o.Err = err.Error()
						o.Class = []string{tgClass(err)}
						return o, err, herr
					}
					_, mats, merr := hydrateDownstreamMaterials(&verifyOptions{}, Step{Name: "build"}, pc)
					o.Rejected = append(o.Rejected, fmt.Sprint(merr), fmt.Sprint(len(mats)))
					o.Pass = producedAConsumedFile(&verifyOptions{}, Step{Name: "build"}, pc, pc)
					return o, err, herr
				}
				off, offChain, offHydr := read(false)
				on, onChain, onHydr := read(true)

				// Switch off: the chain reader is hydratedCollection, refusal
				// for refusal.
				require.Equal(t, fmt.Sprint(offHydr), fmt.Sprint(offChain))
				// Where hydration says the companion is absent, so does the
				// chain reader, with the switch either way.
				for _, p := range []struct{ chain, hydr error }{{offChain, offHydr}, {onChain, onHydr}} {
					if p.hydr != nil && tgClass(p.hydr) == "not-resolved" {
						require.Error(t, p.chain)
						require.Equal(t, p.hydr.Error(), p.chain.Error())
					}
					// The chain reader never refuses what hydration accepts.
					if p.hydr == nil {
						require.NoError(t, p.chain)
					}
				}
				if onChain != nil {
					require.ErrorIs(t, onChain, attestation.ErrTraceNotResolved, "switch on refuses on presence only")
				}
				if offHydr == nil || tgClass(offHydr) == "not-resolved" {
					require.Equal(t, off, on, "chain reader differs with the switch on")
					return
				}
				// A retained companion that does not match its skeleton is the
				// one place the switch-on reader is looser: it checks presence,
				// the gate checked the bytes, and the gate never passes this.
				if onChain == nil {
					loose++
				}
			})
		}
	}
	require.Positive(t, loose, "the switch-on reader accepts a retained companion that hydration refuses: presence only")
}
