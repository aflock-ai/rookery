// jade:ring local

package commandrun

import (
	"bytes"
	"encoding/json"
	"maps"
	"math/rand"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/evidenceindex"
	"github.com/stretchr/testify/require"
)

func sameLazyOutcome(t testing.TB, d *SkeletonDecoder, body []byte, what string) (ok bool) {
	t.Helper()
	typed, terr := d.HydrateTrace(body)
	lazy, lerr := d.HydrateTraceLazy(body)
	if (terr == nil) != (lerr == nil) || (terr != nil && terr.Error() != lerr.Error()) {
		t.Fatalf("%s: outcome differs: typed err=%v, lazy err=%v", what, terr, lerr)
	}
	if terr != nil {
		return false
	}
	if typed.Name() != lazy.Name() || typed.Type() != lazy.Type() || typed.RunType() != lazy.RunType() ||
		typed.Type() != d.HydratedType() {
		t.Fatalf("%s: identity differs: %s/%s/%v vs %s/%s/%v", what, typed.Name(), typed.Type(), typed.RunType(), lazy.Name(), lazy.Type(), lazy.RunType())
	}
	ts, _ := json.Marshal(typed.Schema())
	ls, _ := json.Marshal(lazy.Schema())
	if !bytes.Equal(ts, ls) {
		t.Fatalf("%s: schema differs", what)
	}
	tb, err1 := json.Marshal(typed)
	lb, err2 := json.Marshal(lazy)
	if err1 != nil || err2 != nil || !bytes.Equal(tb, lb) {
		t.Fatalf("%s: marshal differs (%v, %v)", what, err1, err2)
	}
	return true
}

func TestHydrateTraceLazyMatchesTypedOutcome(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(21))
	honest, hostile := 0, 0
	for k := 0; k < 24; k++ {
		rc := syntheticTrace(20+r.Intn(150), 1+r.Intn(30), 0, []string{"", "<&>"}[k%2])
		rc.traceSplitThreshold = 1024
		require.NoError(t, rc.splitTraceIfLarge())
		require.NotNil(t, rc.traceOut)
		skeleton, companion := rc.traceOut.skeleton, rc.traceOut.body
		d := newSkeletonDecoder()
		require.NoError(t, json.Unmarshal(skeleton, d))
		require.True(t, sameLazyOutcome(t, d, companion, "honest"), "honest pair must hydrate")
		honest++
		var top map[string]any
		require.NoError(t, json.Unmarshal(skeleton, &top))
		for key := range top {
			if key == "_meta" {
				continue
			}
			c := maps.Clone(top)
			c[key] = perturb(c[key])
			fb, _ := json.Marshal(c)
			fd := newSkeletonDecoder()
			if json.Unmarshal(fb, fd) == nil {
				sameLazyOutcome(t, fd, companion, "forged skeleton "+key)
				hostile++
			}
		}
		for j := 0; j < 15; j++ {
			mb := mutate(r, companion)
			if fd := forge(t, skeleton, mb); fd != nil {
				sameLazyOutcome(t, fd, mb, "mutated companion")
				hostile++
			}
		}
		// A missing, short and padded companion fail the length/digest binding first.
		for _, b := range [][]byte{nil, companion[:len(companion)/2], append(bytes.Clone(companion), ' ')} {
			sameLazyOutcome(t, d, b, "wrong bytes")
			hostile++
		}
	}
	t.Logf("%d honest and %d hostile cases: identical outcome, identity and marshal", honest, hostile)
}

// Nothing on the verify path may depend on the hydrated run being a *CommandRun
// or on it carrying a capability the lazy view lacks. If *CommandRun ever gains
// one of the interfaces collection.go type-asserts, the lazy view silently
// drops it from the verifier, so this fails first.
func TestHydratedRunImplementsNoVerifyTimeCapability(t *testing.T) {
	var rc any = &CommandRun{}
	for name, probe := range map[string]func(any) bool{
		"Subjecter":          func(a any) bool { _, ok := a.(attestation.Subjecter); return ok },
		"Materialer":         func(a any) bool { _, ok := a.(attestation.Materialer); return ok },
		"Producer":           func(a any) bool { _, ok := a.(attestation.Producer); return ok },
		"BackReffer":         func(a any) bool { _, ok := a.(attestation.BackReffer); return ok },
		"MaterialConflicter": func(a any) bool { _, ok := a.(attestation.MaterialConflicter); return ok },
		"InlineLeafVerifier": func(a any) bool { _, ok := a.(attestation.InlineLeafVerifier); return ok },
		"InlineLeafReporter": func(a any) bool { _, ok := a.(attestation.InlineLeafReporter); return ok },
		"InventoryReporter":  func(a any) bool { _, ok := a.(attestation.InventoryReporter); return ok },
		"InventoryHydrator":  func(a any) bool { _, ok := a.(attestation.InventoryHydrator); return ok },
		"ManifestHydrator":   func(a any) bool { _, ok := a.(attestation.ManifestHydrator); return ok },
		"ManifestWithholder": func(a any) bool { _, ok := a.(attestation.ManifestWithholder); return ok },
	} {
		require.False(t, probe(rc), "*CommandRun implements %s; the lazy view would drop it from the verifier", name)
	}
}

// The lazy result hands its bytes to evidenceindex without a copy, and those
// bytes are exactly what json.Marshal of the typed run produces.
func TestLazyViewIsAnEvidenceIndexViewer(t *testing.T) {
	rc := syntheticTrace(60, 8, 0, "<&>")
	rc.traceSplitThreshold = 1024
	require.NoError(t, rc.splitTraceIfLarge())
	d := newSkeletonDecoder()
	require.NoError(t, json.Unmarshal(rc.traceOut.skeleton, d))
	lazy, err := d.HydrateTraceLazy(rc.traceOut.body)
	require.NoError(t, err)
	typed, err := d.HydrateTrace(rc.traceOut.body)
	require.NoError(t, err)
	want, err := json.Marshal(typed)
	require.NoError(t, err)
	v, ok := lazy.(evidenceindex.Viewer)
	require.True(t, ok, "the lazy result must implement evidenceindex.Viewer")
	require.Equal(t, string(want), string(v.PolicyView()))
	for _, o := range []evidenceindex.Options{{}, {ChunkMinElems: 1}, {ChunkMinElems: 16}} {
		in, err := evidenceindex.NewTapeInputFromViewWith(v, o)
		require.NoError(t, err)
		require.NoError(t, in.Tape().Validate())
		var ref any
		dec := json.NewDecoder(bytes.NewReader(want))
		dec.UseNumber()
		require.NoError(t, dec.Decode(&ref))
		require.True(t, reflect.DeepEqual(ref, in.Tape().Materialize()), "tape of the view differs from decoding it (%+v)", o)
	}
}
