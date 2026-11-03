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

// Package sbcheck carries the node's Seatbelt reader, cilock-sbcheck
// (src/sbcheck.c), and the one cdhash the node admits it by
// (macos-es-observer.md section 13.4). The reader is never signed with an
// identity: clang's linker signs it ad hoc, the built bytes are committed
// beside their source, and cilock embeds them, so the darwin cilock stays a
// CGO_ENABLED=0 cross-build. Before trusting a reading, the node checks the
// running reader's cdhash by pid against ReaderCDHash.
package sbcheck

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Reader is the reader's executable: arm64, signed ad hoc with the hardened
// runtime (no identity), built by
// `make -C src blob` on the toolchain in src/toolchain.pin.
//
//go:embed cilock-sbcheck
var Reader []byte

// ReaderCDHash is Reader's cdhash, lowercase hex: the SHA-256 of its one
// CodeDirectory, cut to 20 bytes, which is what csops(CS_OPS_CDHASH) returns
// for a process running it. TestReaderCDHashIsThePin holds it to the bytes.
const ReaderCDHash = "2db7e871607c68ea541264ffa6cbb4e273181c62"

const (
	lcCodeSignature  = 0x1d
	csSuperBlob      = 0xfade0cc0
	csCodeDirectory  = 0xfade0c02
	slotCodeDir      = 0
	slotAltCodeDir   = 0x1000 // alternate CodeDirectories run 0x1000 to 0x1004
	hashTypeSHA256   = 2
	cdHashTypeOffset = 37
	cdFlagsOffset    = 12

	// CSAdhoc and CSRuntime are CodeDirectory flags, also reported for a
	// running process by csops(CS_OPS_STATUS) beside CS_VALID.
	CSAdhoc   = 0x2
	CSRuntime = 0x10000
)

func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// CDHash is the cdhash of the Mach-O executable b. It refuses a file that is
// not a thin 64-bit Mach-O, one with no code signature, one whose signature
// holds alternate CodeDirectories (the kernel would choose among them), and
// a CodeDirectory that is not SHA-256: a hash it cannot name exactly is never
// a match.
func CDHash(b []byte) (string, error) {
	return cdHashAt(bytes.NewReader(b), int64(len(b)))
}

func cdHashAt(r io.ReaderAt, size int64) (string, error) {
	cd, err := codeDirectory(r, size)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cd)
	return hex.EncodeToString(sum[:20]), nil
}

// CDFlags is the flags word of b's CodeDirectory, under CDHash's refusals.
func CDFlags(b []byte) (uint32, error) {
	cd, err := codeDirectory(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(cd[cdFlagsOffset:]), nil
}

func codeDirectory(r io.ReaderAt, size int64) ([]byte, error) {
	sig, err := signature(r, size)
	if err != nil {
		return nil, err
	}
	cd, err := superBlobCodeDirectory(sig)
	if err != nil {
		return nil, err
	}
	if cd[cdHashTypeOffset] != hashTypeSHA256 {
		return nil, fmt.Errorf("macho: CodeDirectory hash type %d, want SHA-256", cd[cdHashTypeOffset])
	}
	return cd, nil
}

// signature is the bytes LC_CODE_SIGNATURE names in the size-byte image r,
// its one code signature.
func signature(r io.ReaderAt, size int64) ([]byte, error) {
	f, err := macho.NewFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var sig []byte
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) < 16 || le32(raw) != lcCodeSignature {
			continue
		}
		if sig != nil {
			return nil, errors.New("macho: two code signatures")
		}
		off, n := uint64(le32(raw[8:])), uint64(le32(raw[12:]))
		if size < 0 || off+n > uint64(size) || n < 12 {
			return nil, errors.New("macho: code signature outside the file")
		}
		sig = make([]byte, n)
		if _, err := r.ReadAt(sig, int64(off)); err != nil { // #nosec G115 -- off+n is within size, an int64
			return nil, fmt.Errorf("macho: reading the code signature: %w", err)
		}
	}
	if sig == nil {
		return nil, errors.New("macho: not code-signed")
	}
	return sig, nil
}

// ImageCDHash is the cdhash an arm64 Mac's kernel computes for the
// size-byte executable r when it runs it: a thin arm64 image's, or the one
// arm64 slice's of a fat image (the darwin shim names the agent by it,
// macos-es-observer.md section 13.3). Under CDHash's refusals, it also
// refuses a thin image for another cpu and a fat image with no arm64 slice
// or more than one, where it could not say which the kernel picks.
func ImageCDHash(r io.ReaderAt, size int64) (string, error) {
	if ff, err := macho.NewFatFile(io.NewSectionReader(r, 0, size)); err == nil {
		var slice *macho.FatArch
		for i := range ff.Arches {
			if ff.Arches[i].Cpu != macho.CpuArm64 {
				continue
			}
			if slice != nil {
				return "", errors.New("macho: two arm64 slices")
			}
			slice = &ff.Arches[i]
		}
		if slice == nil {
			return "", errors.New("macho: no arm64 slice")
		}
		return cdHashAt(io.NewSectionReader(r, int64(slice.Offset), int64(slice.Size)), int64(slice.Size))
	}
	f, err := macho.NewFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return "", err
	}
	cpu := f.Cpu
	_ = f.Close()
	if cpu != macho.CpuArm64 {
		return "", fmt.Errorf("macho: a %v image, not arm64", cpu)
	}
	return cdHashAt(r, size)
}

// superBlobCodeDirectory is the one CodeDirectory in the signature's
// superblob, refusing alternates and any slot it cannot bound.
func superBlobCodeDirectory(sig []byte) ([]byte, error) {
	be := binary.BigEndian
	if be.Uint32(sig) != csSuperBlob {
		return nil, errors.New("macho: code signature is not a superblob")
	}
	count := uint64(be.Uint32(sig[8:]))
	if 12+count*8 > uint64(len(sig)) {
		return nil, errors.New("macho: superblob index outside the signature")
	}
	var cd []byte
	for i := uint64(0); i < count; i++ {
		typ, off := be.Uint32(sig[12+i*8:]), uint64(be.Uint32(sig[16+i*8:]))
		if typ >= slotAltCodeDir && typ <= slotAltCodeDir+4 {
			return nil, errors.New("macho: alternate CodeDirectories")
		}
		if typ != slotCodeDir {
			continue
		}
		if cd != nil || off+8 > uint64(len(sig)) {
			return nil, errors.New("macho: CodeDirectory slot is malformed")
		}
		n := uint64(be.Uint32(sig[off+4:]))
		if be.Uint32(sig[off:]) != csCodeDirectory || n <= cdHashTypeOffset || off+n > uint64(len(sig)) {
			return nil, errors.New("macho: CodeDirectory is malformed")
		}
		cd = sig[off : off+n]
	}
	if cd == nil {
		return nil, errors.New("macho: no CodeDirectory")
	}
	return cd, nil
}
