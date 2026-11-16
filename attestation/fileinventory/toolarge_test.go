// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package fileinventory

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// entriesNear returns entries whose encoded payload is just over or just
// under MaxBytes, by padding each path. Each entry costs a fixed framing plus
// its path, so the count needed is computed from one measured entry.
func entriesNear(t *testing.T, over bool) []Entry {
	t.Helper()
	pad := strings.Repeat("p", 4000)
	entry := func(i int) Entry {
		return Entry{Path: fmt.Sprintf("%s/%08d", pad, i), FileDigest: fmt.Sprintf("%064x", i+1)}
	}
	_, one, err := Encode("product", "walk", []Entry{entry(0)})
	require.NoError(t, err)
	_, two, err := Encode("product", "walk", []Entry{entry(0), entry(1)})
	require.NoError(t, err)
	per := len(two) - len(one)
	framing := len(one) - per
	n := (MaxBytes - framing) / per
	if over {
		n++
	}
	entries := make([]Entry, n)
	for i := range entries {
		entries[i] = entry(i)
	}
	return entries
}

// A payload past MaxBytes is refused with an error that says so: the entry
// count, the size and the limit. It used to surface from Reference.Validate as
// "file inventory: invalid digest or byte count", which reads like corruption
// and names nothing the operator can act on.
func TestEncodeRefusesAnOversizedPayloadByName(t *testing.T) {
	entries := entriesNear(t, true)
	_, _, err := Encode("product", "trace", entries)
	require.Error(t, err)

	var tooLarge *ErrTooLarge
	require.True(t, errors.As(err, &tooLarge), "want *ErrTooLarge, got %T: %v", err, err)
	require.Equal(t, "product", tooLarge.Kind)
	require.Equal(t, len(entries), tooLarge.Entries)
	require.Greater(t, tooLarge.Bytes, MaxBytes)

	msg := err.Error()
	require.NotContains(t, msg, "invalid digest")
	require.Contains(t, msg, fmt.Sprint(len(entries)))
	require.Contains(t, msg, "64 MiB")
}

// The largest payload that fits still encodes: the check is "over", not "at".
func TestEncodeAcceptsAPayloadUnderTheLimit(t *testing.T) {
	entries := entriesNear(t, false)
	ref, body, err := Encode("product", "trace", entries)
	require.NoError(t, err)
	require.LessOrEqual(t, len(body), MaxBytes)
	require.Equal(t, len(body), ref.Bytes)
}
