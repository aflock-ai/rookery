// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package blobaddr

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The known-answer vector in the design doc (5.2). Every implementation of the
// PAE must reproduce these bytes and this address.
func TestKnownAnswerVector(t *testing.T) {
	pae, err := PAE(TypeCommandRunTrace, []byte("{}"))
	require.NoError(t, err)
	require.Equal(t, "BLOBv1 48 application/vnd.aflock.command-run-trace.v1+json 2 {}", string(pae))
	require.Len(t, pae, 63)

	addr, err := Address(TypeCommandRunTrace, []byte("{}"))
	require.NoError(t, err)
	require.Equal(t, "894f74b630e835014c1abc0d4301ebad1f4548b04a402785860c41a15aeec647", addr)
}

// The same bytes under two types are two addresses: a blob fetched for the
// wrong kind never reaches the address its reference names.
func TestTheTypeIsPartOfTheAddress(t *testing.T) {
	body := []byte(`{"entries":[]}`)
	a, err := Address(TypeFileInventory, body)
	require.NoError(t, err)
	b, err := Address(TypeCommandRunTrace, body)
	require.NoError(t, err)
	require.NotEqual(t, a, b)
}

// Pairs whose plain concatenation is identical get different addresses, because
// the lengths frame each field.
func TestFramingRemovesConcatenationAmbiguity(t *testing.T) {
	pairs := [][2]string{
		{"application/x", "yz"},
		{"application/xy", "z"},
		{"application/xyz", ""},
		{"application/x", "2 yz"},
	}
	seen := map[string][2]string{}
	for _, p := range pairs {
		addr, err := Address(p[0], []byte(p[1]))
		require.NoError(t, err)
		prev, dup := seen[addr]
		require.False(t, dup, "%v and %v share an address", prev, p)
		seen[addr] = p
	}
	// A body cannot be extended or truncated under the same declared length.
	h, err := NewHasher(TypeCommandRunTrace, 2)
	require.NoError(t, err)
	_, _ = h.Write([]byte("{}x"))
	_, err = h.Sum()
	require.ErrorIs(t, err, ErrLengthMismatch)
	h, err = NewHasher(TypeCommandRunTrace, 2)
	require.NoError(t, err)
	_, _ = h.Write([]byte("{"))
	_, err = h.Sum()
	require.ErrorIs(t, err, ErrLengthMismatch)
}

// A blob address can never equal a DSSE signing input: the first field differs.
func TestTheEncodingIsDisjointFromDSSE(t *testing.T) {
	pae, err := PAE(TypeCommandRunTrace, []byte("{}"))
	require.NoError(t, err)
	require.False(t, strings.HasPrefix(string(pae), "DSSEv1 "))
}

// Streaming and one-shot agree.
func TestStreamingMatchesOneShot(t *testing.T) {
	body := []byte(strings.Repeat("abc", 10000))
	want, err := Address(TypeFileInventory, body)
	require.NoError(t, err)
	h, err := NewHasher(TypeFileInventory, int64(len(body)))
	require.NoError(t, err)
	for i := 0; i < len(body); i += 7 {
		end := min(i+7, len(body))
		_, _ = h.Write(body[i:end])
	}
	got, err := h.Sum()
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestValidateType(t *testing.T) {
	for _, ok := range []string{TypeCommandRunTrace, TypeFileInventory, TypeMaterialManifest, "a"} {
		require.NoError(t, ValidateType(ok), ok)
	}
	for _, bad := range []string{"", "Application/x", "a b", "a\nb", "a;b", strings.Repeat("a", 201)} {
		require.ErrorIs(t, ValidateType(bad), ErrInvalidType, "%q", bad)
	}
	_, err := Header("ok", -1)
	require.Error(t, err)
}
