// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package commandrun

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The raw blob a store holds is exactly the companion's predicate bytes, with
// no envelope (docs/design/planned/cilock-attestation-sidecar.md, 5.2). A trace
// over the statement limit, split, hydrates from those bytes alone with every
// process and opened file, checked against the skeleton's digest, length and
// counts; source.TraceLookup is what returns them (attestation/source/blob_test.go).
func TestASplitTraceHydratesFromItsBlobWithEveryLeaf(t *testing.T) {
	t.Parallel()
	rc := finish(t, syntheticTrace(busyboxProcesses, busyboxOpens, 0, ""))
	require.Equal(t, SkeletonType, rc.Type())
	d := decodeSkeleton(t, marshalled(t, rc))
	blob := append([]byte(nil), rc.traceOut.body...)
	require.Equal(t, blob, marshalled(t, rc.Companions()[0]), "the blob is the companion predicate, byte for byte")

	view, err := d.HydrateTrace(blob)
	require.NoError(t, err)
	run := view.(*CommandRun)
	require.Len(t, run.Processes, busyboxProcesses)
	opened := 0
	for _, p := range run.Processes {
		opened += len(p.OpenedFiles)
	}
	require.Equal(t, busyboxProcesses*busyboxOpens, opened)

	for name, bad := range map[string][]byte{
		"truncated": blob[:len(blob)-1],
		"extended":  append(append([]byte(nil), blob...), ' '),
		"one byte":  oneByteOff(blob),
	} {
		_, err := d.HydrateTrace(bad)
		require.ErrorIs(t, err, attestation.ErrTraceMismatch, name)
	}
}

// oneByteOff returns blob with its middle byte changed, same length.
func oneByteOff(blob []byte) []byte {
	b := append([]byte(nil), blob...)
	b[len(b)/2] ^= 0x01
	return b
}
