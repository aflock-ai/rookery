// jade:ring local

package commandrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// Collection.ResolveTracesLazy (the page-fault switch) against
// Collection.ResolveTraces, over the real skeleton decoder: for an honest pair
// and for hostile companions the two return the same refusal (text and typed
// cause) or the same collection (entry Type, Name, RunType, schema and marshal
// bytes), and the companions they report using are the same.
func TestResolveTracesLazyMatchesTyped(t *testing.T) {
	r := rand.New(rand.NewSource(33))
	honest, hostile := 0, 0
	for k := 0; k < 12; k++ {
		rc := syntheticTrace(20+r.Intn(120), 1+r.Intn(20), 0, []string{"", "<&>"}[k%2])
		rc.traceSplitThreshold = 1024
		require.NoError(t, rc.splitTraceIfLarge())
		require.NotNil(t, rc.traceOut)
		skeleton, companion := rc.traceOut.skeleton, rc.traceOut.body
		d := newSkeletonDecoder()
		require.NoError(t, json.Unmarshal(skeleton, d))
		digest := d.TraceDigest()

		bodies := [][]byte{companion, nil, companion[:len(companion)/2], append(bytes.Clone(companion), ' ')}
		for j := 0; j < 10; j++ {
			bodies = append(bodies, mutate(r, companion))
		}
		for i, b := range bodies {
			coll := attestation.Collection{Name: "build", Attestations: []attestation.CollectionAttestation{{Type: d.Type(), Attestation: d}}}
			lookup := func(string) ([]byte, bool) { return b, b != nil }
			tc, tb, terr := coll.ResolveTraces(lookup)
			lc, lb, lerr := coll.ResolveTracesLazy(lookup)
			if terr != nil || lerr != nil {
				require.Equal(t, terr == nil, lerr == nil, "body %d: typed err=%v lazy err=%v", i, terr, lerr)
				require.Equal(t, terr.Error(), lerr.Error(), "body %d", i)
				for _, target := range []error{attestation.ErrTraceNotResolved, attestation.ErrTraceMismatch} {
					require.Equal(t, errors.Is(terr, target), errors.Is(lerr, target), "body %d: refusal class", i)
				}
				hostile++
				continue
			}
			if i == 0 {
				honest++
			}
			require.Equal(t, tb, lb, "body %d: companions used", i)
			require.Contains(t, tb, digest)
			require.Len(t, lc.Attestations, len(tc.Attestations))
			for n := range tc.Attestations {
				ta, la := tc.Attestations[n], lc.Attestations[n]
				require.Equal(t, ta.Type, la.Type)
				require.Equal(t, ta.Attestation.Name(), la.Attestation.Name())
				require.Equal(t, ta.Attestation.Type(), la.Attestation.Type())
				require.Equal(t, ta.Attestation.RunType(), la.Attestation.RunType())
				ts, _ := json.Marshal(ta.Attestation.Schema())
				ls, _ := json.Marshal(la.Attestation.Schema())
				require.Equal(t, ts, ls)
				tm, e1 := json.Marshal(ta.Attestation)
				lm, e2 := json.Marshal(la.Attestation)
				require.NoError(t, e1)
				require.NoError(t, e2)
				require.Equal(t, tm, lm, "body %d: marshal bytes", i)
			}
			// The input collection is still the signed one.
			require.Same(t, d, coll.Attestations[0].Attestation)
		}
	}
	t.Logf("%d honest and %d refused or mutated cases: identical outcome", honest, hostile)
}
