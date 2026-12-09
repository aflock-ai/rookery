// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package commandrun

import (
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The kyverno v0.9.1 probe case: `go get` failed, so the wrapped command
// exited non-zero, Attest returned at runCmd's error, and the split decision at
// the end of Attest never ran. The 17.8 MiB v0.2 trace stayed inline and the
// whole statement was refused, so a failed build left no evidence at all. The
// decision belongs where the trace is final: Finalize, which runs whether or
// not Attest returned an error.
func TestFinalizeSplitsATraceAttestNeverReached(t *testing.T) {
	t.Parallel()
	rc := syntheticTrace(busyboxProcesses, busyboxOpens, 1, "")
	rc.Summary = &TraceSummary{}
	ctx, err := attestation.NewContext("build", nil)
	require.NoError(t, err)

	require.NoError(t, rc.Finalize(ctx))
	require.Equal(t, SkeletonType, rc.Type(), "an oversized trace of a FAILED command must still move to the companion")
	require.Len(t, rc.Companions(), 1)
	require.Less(t, len(marshalled(t, rc)), 64<<10)
}

// What Finalize adds to the summary must reach the signed evidence. Splitting
// at the end of Attest froze the skeleton and companion bytes before Finalize
// counted the trace's materials and products, so a split run signed a summary
// that said zero.
func TestSplitTraceCarriesWhatFinalizeRecorded(t *testing.T) {
	t.Parallel()
	rc := syntheticTrace(busyboxProcesses, busyboxOpens, 0, "")
	rc.Summary = &TraceSummary{}
	require.NoError(t, rc.splitTraceIfLarge()) // what Attest used to do
	ctx, err := attestation.NewContext("build", nil)
	require.NoError(t, err)

	require.NoError(t, rc.Finalize(ctx))
	n := rc.Summary.Totals.Materials
	require.Positive(t, n, "precondition: Finalize counted the trace's inputs")
	want := fmt.Sprintf(`"totals":{"materials":%d`, n)
	require.Contains(t, string(marshalled(t, rc.Companions()[0])), want,
		"the companion must be the trace as finalized, not as Attest left it")
	require.Contains(t, string(marshalled(t, rc)), want,
		"the skeleton keeps the summary, so it must carry it too")
}

// A split that fails (a companion over the ceiling a verifier accepts) keeps
// the whole trace inline. Nothing is dropped: the statement either fits, or
// the signing size limit refuses it with a breakdown. This is why Finalize
// logs the split error rather than returning it -- the context only logs a
// Finalize error anyway, and the inline trace is the safe fallback.
func TestFailedSplitKeepsTheWholeTraceInline(t *testing.T) {
	saved := maxTraceCompanionBytes
	maxTraceCompanionBytes = 1 << 10
	t.Cleanup(func() { maxTraceCompanionBytes = saved })

	rc := syntheticTrace(busyboxProcesses, busyboxOpens, 0, "")
	rc.Summary = &TraceSummary{}
	ctx, err := attestation.NewContext("build", nil)
	require.NoError(t, err)

	require.NoError(t, rc.Finalize(ctx))
	require.Equal(t, Type, rc.Type(), "no skeleton without a companion a verifier can accept")
	require.Empty(t, rc.Companions())
	require.Len(t, rc.Processes, busyboxProcesses, "every process stays in the predicate")
}
