// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package commandrun

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A trace under its own split threshold still moves when the collection is
// over the signing limit.
func TestDetachForSizeSplitsATraceUnderItsThreshold(t *testing.T) {
	rc := syntheticTrace(20, 10, 0, "")
	require.NoError(t, rc.splitTraceIfLarge())
	require.Equal(t, Type, rc.Type(), "precondition: small trace stays inline")

	what, ok := rc.DetachForSize()
	require.True(t, ok)
	require.NotEmpty(t, what)
	require.Equal(t, SkeletonType, rc.Type())
	require.Len(t, rc.Companions(), 1)
	require.Equal(t, DefaultTraceSplitThreshold, rc.traceSplitThreshold, "the operator's threshold is restored")
}

// --attestor-command-run-trace-split-threshold=0 means never split.
func TestDetachForSizeRespectsNeverSplit(t *testing.T) {
	rc := syntheticTrace(20, 10, 0, "")
	rc.traceSplitThreshold = 0
	_, ok := rc.DetachForSize()
	require.False(t, ok)
	require.Equal(t, Type, rc.Type())
}
