// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"context"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// fanoutUnfilteredSource is a Sourcer that ignores the attestation types the
// engine hands Search, as a store that cannot filter by type would.
type fanoutUnfilteredSource struct{ mem *source.MemorySource }

func (s fanoutUnfilteredSource) Search(ctx context.Context, name string, digests, _ []string) ([]source.CollectionEnvelope, error) {
	return s.mem.Search(ctx, name, digests, nil)
}

func (s fanoutUnfilteredSource) SearchByPredicateType(ctx context.Context, types, digests []string) ([]source.StatementEnvelope, error) {
	return s.mem.SearchByPredicateType(ctx, types, digests)
}

// fanoutBatchOnly hides SearchStream so the engine takes the batch path.
type fanoutBatchOnly struct{ source.VerifiedSourcer }

// TestSubjectFanout_CountsOnlyCandidatesCarryingRequiredTypes is the
// reproduction from the cilock-policy real-source differential (case
// fanout-flood): maxFanout 1, one collection carrying the step's required type
// and one authorized collection on the same seed that lacks it. MemorySource
// never returns the second (the engine hands Search the step's types), so
// through it the seed is no hub and the verify passes. Before the fix a source
// that does not filter returned both, the guard counted two, and the same
// evidence failed. The guard now counts only candidates carrying every
// required type, so every source gives the filtered verdict, batch and
// streamed. Two collections that both carry the type still make the seed a hub.
func TestSubjectFanout_CountsOnlyCandidatesCarryingRequiredTypes(t *testing.T) {
	f := newInvFixture(t)
	const otherType = "https://test.invariant/other/v0.1"
	pol := Policy{
		Expires:    metav1.Time{Time: time.Now().Add(time.Hour)},
		PublicKeys: f.publicKeys(),
		Steps: map[string]Step{"s0": {
			Name: "s0", Attestations: []Attestation{{Type: invAttType}}, Functionaries: []Functionary{f.functionary()},
		}},
	}
	good := invCollection(t, f, "g", "s0", []string{invDigestSeed}, map[string]string{invAttType: `{}`}, nil)
	untyped := invCollection(t, f, "x", "s0", []string{invDigestSeed}, map[string]string{otherType: `{}`}, nil)
	twin := invCollection(t, f, "y", "s0", []string{invDigestSeed}, map[string]string{invAttType: `{"twin":true}`}, nil)

	verify := func(corpus []source.CollectionEnvelope, filtered, streamed bool) bool {
		t.Helper()
		mem := source.NewMemorySource()
		for _, e := range corpus {
			require.NoError(t, mem.LoadEnvelope(e.Reference, e.Envelope))
		}
		var src source.Sourcer = mem
		if !filtered {
			src = fanoutUnfilteredSource{mem: mem}
		}
		var vs source.VerifiedSourcer = source.NewVerifiedSource(src, dsse.VerifyWithVerifiers(f.verifier))
		if !streamed {
			vs = fanoutBatchOnly{vs}
		}
		pass, _, err := pol.Verify(context.Background(), WithVerifiedSource(vs),
			WithSubjectDigests([]string{invDigestSeed}), WithMaxSubjectFanout(1))
		return err == nil && pass
	}
	for _, filtered := range []bool{true, false} {
		for _, streamed := range []bool{false, true} {
			require.True(t, verify([]source.CollectionEnvelope{good, untyped}, filtered, streamed),
				"filtered=%v streamed=%v: a collection lacking the required type must not make the seed a hub", filtered, streamed)
			require.False(t, verify([]source.CollectionEnvelope{good, twin}, filtered, streamed),
				"filtered=%v streamed=%v: two typed collections on one seed must still make it a hub", filtered, streamed)
		}
	}
}
