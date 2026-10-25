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
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	cpuARM64  = 0x0100000c
	cpuX86_64 = 0x01000007
)

// fat wraps thin slices, each with its cpu type, in a fat (universal)
// header, every slice at a 16 KiB boundary as lipo lays them out.
func fat(slices map[uint32][]byte, order ...uint32) []byte {
	be := binary.BigEndian
	var b bytes.Buffer
	_ = binary.Write(&b, be, []uint32{0xcafebabe, uint32(len(order))})
	off := uint32(0x4000)
	var body []byte
	seen := map[uint32]uint32{}
	for _, cpu := range order {
		s := slices[cpu]
		sub := seen[cpu] * 2 // a repeated cpu is another subtype (arm64, then arm64e)
		seen[cpu]++
		_ = binary.Write(&b, be, []uint32{cpu, sub, off, uint32(len(s)), 14})
		body = append(body, make([]byte, int(off)-0x4000-len(body))...)
		body = append(body, s...)
		off += (uint32(len(s)) + 0x3fff) &^ 0x3fff
	}
	out := append(b.Bytes(), make([]byte, 0x4000-b.Len())...)
	return append(out, body...)
}

// ImageCDHash is the cdhash the kernel computes for the image it runs:
// the thin arm64 file's, or the one arm64 slice of a fat file's.
func TestImageCDHashReadsAThinOrAOneArm64SliceImage(t *testing.T) {
	for name, b := range map[string][]byte{
		"thin":             Reader,
		"fat, arm64 only":  fat(map[uint32][]byte{cpuARM64: Reader}, cpuARM64),
		"fat, x86 + arm64": fat(map[uint32][]byte{cpuARM64: Reader, cpuX86_64: Reader}, cpuX86_64, cpuARM64),
	} {
		got, err := ImageCDHash(bytes.NewReader(b), int64(len(b)))
		require.NoError(t, err, name)
		require.Equal(t, ReaderCDHash, got, name)
	}
}

// An image whose run-time cdhash it cannot name exactly is refused: no
// signature, no arm64 slice, or two the kernel would choose between.
func TestImageCDHashRefusesAnImageItCannotName(t *testing.T) {
	unsigned := append([]byte{}, Reader...)
	unsigned[signatureLoad(t, unsigned)] = 0
	for name, b := range map[string][]byte{
		"unsigned thin":  unsigned,
		"unsigned slice": fat(map[uint32][]byte{cpuARM64: unsigned}, cpuARM64),
		"no arm64 slice": fat(map[uint32][]byte{cpuX86_64: Reader}, cpuX86_64),
		"two arm64":      fat(map[uint32][]byte{cpuARM64: Reader}, cpuARM64, cpuARM64),
		"not a Mach-O":   []byte("#!/bin/sh\n"),
		"empty":          nil,
	} {
		_, err := ImageCDHash(bytes.NewReader(b), int64(len(b)))
		require.Error(t, err, name)
	}
}
