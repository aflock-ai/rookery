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

// jade:ring local

package sbcheck

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The pin is the cdhash of the bytes cilock embeds, so the constant and the
// blob cannot drift apart: a rebuilt blob without a new pin goes red here, on
// every OS. Whether the blob is what src/ builds is reproduce_darwin_test.go's.
func TestReaderCDHashIsThePin(t *testing.T) {
	got, err := CDHash(Reader)
	require.NoError(t, err)
	require.Equal(t, ReaderCDHash, got)
}

// The node requires the hardened runtime on the live reader (section 13.4),
// so the embedded bytes must carry it, signed ad hoc and by nothing else.
func TestReaderIsAdhocWithTheHardenedRuntime(t *testing.T) {
	flags, err := CDFlags(Reader)
	require.NoError(t, err)
	require.Equal(t, uint32(CSAdhoc|CSRuntime), flags&(CSAdhoc|CSRuntime))
}

func TestCDHashRefusesWhatItCannotRead(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":     nil,
		"not macho": []byte("#!/bin/sh\necho hi\n"),
		"truncated": Reader[:len(Reader)/2],
		"no signature": func() []byte {
			b := append([]byte{}, Reader...)
			sig := signatureLoad(t, b)
			b[sig] = 0 // the LC_CODE_SIGNATURE command becomes an unknown one
			return b
		}(),
	} {
		_, err := CDHash(b)
		require.Error(t, err, name)
	}
}

// signatureLoad is the offset of the LC_CODE_SIGNATURE load command in b.
func signatureLoad(t *testing.T, b []byte) int {
	t.Helper()
	off := 32 // mach_header_64
	for i := 0; i < int(le32(b[16:])); i++ {
		if le32(b[off:]) == lcCodeSignature {
			return off
		}
		off += int(le32(b[off+4:]))
	}
	t.Fatal("no LC_CODE_SIGNATURE")
	return 0
}
