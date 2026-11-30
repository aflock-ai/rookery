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

// #19083: a dependency's command-run trace is most of its evidence. A step
// whose rego reads one field of another attestor must not hydrate the trace
// companion of every dependency collection just to leave it out of input.steps.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

func unreadTraceResults(skeletons []*kvSkeleton, companions map[string][]byte) map[string]StepResult {
	atts := make([]attestation.CollectionAttestation, 0, 1+len(skeletons))
	atts = append(atts, needAtt(needTypeA, map[string]interface{}{"verdict": "ok"}))
	for _, s := range skeletons {
		atts = append(atts, attestation.CollectionAttestation{Type: lvV03, Attestation: s})
	}
	pc := needCollection("ref-1", atts...)
	pc.traces = forgeVerifiedTraces(companions)
	return map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{pc}}}
}

const readsOnlyA = `deny[msg] { input.steps.scan["` + needTypeA + `"].verdict != "ok"; msg := "bad" }`

func TestUnreadTraceIsNotHydrated(t *testing.T) {
	withLazy(t, false)
	body, d := kvCompanion("a")
	results := unreadTraceResults([]*kvSkeleton{{Digest: d}}, map[string][]byte{d: body})

	t.Run("a policy that reads another type never hydrates the trace", func(t *testing.T) {
		step := needStep(readsOnlyA)
		before := kvHydrations.Load()
		ctx, err := buildStepRegoContextNeeded(step, results, nil, stepRegoNeed(step))
		require.NoError(t, err)
		require.Equal(t, before, kvHydrations.Load(), "the unread trace companion was hydrated")
		scan := ctx["scan"].(map[string]interface{})
		require.Contains(t, scan, needTypeA)
		require.NotContains(t, scan, lvV02)
	})
	t.Run("a policy that reads the trace still gets it", func(t *testing.T) {
		step := needStep(`deny[msg] { input.steps.scan["` + lvV02 + `"].hydrated.cmd[_] == "b"; msg := "bad" }`)
		before := kvHydrations.Load()
		ctx, err := buildStepRegoContextNeeded(step, results, nil, stepRegoNeed(step))
		require.NoError(t, err)
		require.Greater(t, kvHydrations.Load(), before)
		require.Contains(t, ctx["scan"].(map[string]interface{}), lvV02)
	})
	t.Run("the full context still hydrates it", func(t *testing.T) {
		before := kvHydrations.Load()
		ctx, err := buildStepRegoContextNeeded(needStep(readsOnlyA), results, nil, nil)
		require.NoError(t, err)
		require.Greater(t, kvHydrations.Load(), before)
		require.Contains(t, ctx["scan"].(map[string]interface{}), lvV02)
	})
}

// Skipping the hydration must not change which collections the context keeps
// or refuses: a missing companion still drops the collection, and two bodies of
// the trace type are still compared, read or not.
func TestUnreadTraceKeepsTheFullContextOutcome(t *testing.T) {
	withLazy(t, false)
	a, da := kvCompanion("a")
	b, db := kvCompanion("b")
	_, dMissing := kvCompanion("missing")
	cases := []struct {
		name       string
		skeletons  []*kvSkeleton
		companions map[string][]byte
	}{
		{"companion present", []*kvSkeleton{{Digest: da}}, map[string][]byte{da: a}},
		{"companion missing", []*kvSkeleton{{Digest: dMissing}}, map[string][]byte{da: a}},
		{"companion bytes not the signed ones", []*kvSkeleton{{Digest: da}}, map[string][]byte{da: b}},
		{"no traces retained", []*kvSkeleton{{Digest: da}}, nil},
		{"two different traces", []*kvSkeleton{{Digest: da}, {Digest: db}}, map[string][]byte{da: a, db: b}},
		{"the same trace twice", []*kvSkeleton{{Digest: da}, {Digest: da}}, map[string][]byte{da: a}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			results := unreadTraceResults(tc.skeletons, tc.companions)
			step := needStep(readsOnlyA)
			full, fullErr := buildStepRegoContextNeeded(step, results, nil, nil)
			sel, selErr := buildStepRegoContextNeeded(step, results, nil, stepRegoNeed(step))
			require.Equal(t, fmt.Sprint(fullErr), fmt.Sprint(selErr))
			require.Equal(t, scanTypeA(full), scanTypeA(sel), "the collection is kept or skipped alike")
		})
	}
}

// scanTypeA is what input.steps.scan[needTypeA] holds, or "absent".
func scanTypeA(ctx map[string]interface{}) string {
	scan, ok := ctx["scan"].(map[string]interface{})
	if !ok {
		return "absent"
	}
	return fmt.Sprint(scan[needTypeA])
}

// The issue's heap assertion: building the context for a one-field read over a
// dependency with a large trace allocates a small fraction of the trace.
func TestUnreadTraceAllocatesLittle(t *testing.T) {
	withLazy(t, false)
	var sb strings.Builder
	sb.WriteString(`{"cmd":[`)
	for i := 0; i < 300000; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"/usr/lib/jvm/some/long/path/component-%08d/file.class"`, i)
	}
	sb.WriteString(`]}`)
	body := []byte(sb.String())
	sum := sha256.Sum256(body)
	d := hex.EncodeToString(sum[:])
	results := unreadTraceResults([]*kvSkeleton{{Digest: d}}, map[string][]byte{d: body})
	step := needStep(readsOnlyA)
	need := stepRegoNeed(step)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	ctx, err := buildStepRegoContextNeeded(step, results, nil, need)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.Equal(t, "map[verdict:ok]", scanTypeA(ctx), "the collection must be kept, not skipped")
	allocated := after.TotalAlloc - before.TotalAlloc
	require.Less(t, allocated, uint64(len(body)/16), "allocated %d bytes for a %d-byte trace nobody reads", allocated, len(body))
}

// A skeleton whose hydrated type is unknown until hydration (no TraceViewer)
// beside one that is known: the collection is hydrated whole, so the conflict
// count is the one hydration gives.
func TestUnreadTraceWithAnUnknownHydratorHydratesTheCollection(t *testing.T) {
	withLazy(t, false)
	body, d := kvCompanion("a")
	pc := needCollection("ref-1",
		needAtt(needTypeA, map[string]interface{}{"verdict": "ok"}),
		attestation.CollectionAttestation{Type: lvV03, Attestation: &kvSkeleton{Digest: d}},
		attestation.CollectionAttestation{Type: fakeTraceType, Attestation: &fakeTrace{Digest: d}})
	pc.traces = forgeVerifiedTraces(map[string][]byte{d: body})
	coll, err := pc.signedCollection()
	require.NoError(t, err)
	step := needStep(readsOnlyA)
	out, err := omitUnreadTraces(coll, pc.traceBodies(), "scan", stepRegoNeed(step))
	require.NoError(t, err)
	for _, att := range out.Attestations {
		_, placeholder := att.Attestation.(unreadTrace)
		require.False(t, placeholder, "nothing is left out of a collection with an unknown hydrated type")
	}
}
