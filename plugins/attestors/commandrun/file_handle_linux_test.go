// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Handles in each filesystem's layout (xfs's measured on the crawl box, 7.0).
// Every decode must return the generation the handle carries, and only when
// the inode number it carries is the file's st_ino. overlayfs's handle wraps
// another filesystem's and is not read: no generation.
func TestDecodeHandleGeneration(t *testing.T) {
	for _, c := range []struct {
		name  string
		typ   int32
		hex   string
		tmpfs bool
		ino   uint64
		gen   uint32
		err   error
	}{
		{"overlayfs OVL_FILEID_V1 (not read)", 0xf8, "000000 00fb2104 81 00112233445566778899aabbccddeeff a803de2f01000000 545af310", false, 5098046376, 0, errNoGeneration},
		{"tmpfs {gen, ino_lo, ino_hi}", fileIDIno32Gen, "acd5ed2f 02000000 00000000", true, 2, 0x2fedd5ac, nil},
		{"tmpfs handle read as ext4's layout", fileIDIno32Gen, "acd5ed2f 02000000 00000000", false, 2, 0, errNoGeneration},
		{"tmpfs, 64-bit inode number", fileIDIno32Gen, "efbeadde 01000000 01000000", true, 1<<32 | 1, 0xdeadbeef, nil},
		{"xfs FILEID_INO64_GEN", fileIDIno64Gen, "a803de2f01000000 545af310", false, 5098046376, 0x10f35a54, nil},
		{"xfs FILEID_INO64_GEN_PARENT", fileIDIno64GenParent, "a803de2f01000000 545af310 0100000000000000 02000000", false, 5098046376, 0x10f35a54, nil},
		{"ext4 FILEID_INO32_GEN", fileIDIno32Gen, "0c000000 efbeadde", false, 12, 0xdeadbeef, nil},
		{"ext4 FILEID_INO32_GEN_PARENT", fileIDIno32GenParent, "0c000000 efbeadde 02000000 01000000", false, 12, 0xdeadbeef, nil},
		{"ext4, another inode's handle", fileIDIno32Gen, "0c000000 efbeadde", false, 13, 0, errNoGeneration},
		{"ext4, short", fileIDIno32Gen, "0c000000", false, 12, 0, errNoGeneration},
		{"btrfs {objectid, root, gen}", fileIDBtrfs, "0101000000000000 0500000000000000 04030201", false, 257, 0x01020304, nil},
		{"btrfs, short", fileIDBtrfs, "0101000000000000 0500000000000000", false, 257, 0, errNoGeneration},
		{"an unknown handle type", 0x99, "0c000000 efbeadde", false, 12, 0, errNoGeneration},
	} {
		t.Run(c.name, func(t *testing.T) {
			if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
				t.Skip("vectors are little-endian")
			}
			g, err := decodeHandleGeneration(c.typ, mustHex(t, c.hex), c.tmpfs, c.ino)
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("err = %v, want %v", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g.id.ino != c.ino || g.id.gen != c.gen {
				t.Fatalf("decoded ino %d gen %#x, want %d %#x", g.id.ino, g.id.gen, c.ino, c.gen)
			}
			if g.source != genSourceHandle {
				t.Fatalf("source = %q, want %q", g.source, genSourceHandle)
			}
		})
	}
}

// stubNameToHandleAt replaces name_to_handle_at for the rest of the test.
func stubNameToHandleAt(t *testing.T, fn func(dirfd int, path string, flags int) (unix.FileHandle, int, error)) {
	t.Helper()
	prev := nameToHandleAt
	nameToHandleAt = fn
	t.Cleanup(func() { nameToHandleAt = prev })
}

// A kernel before 6.5 refuses AT_HANDLE_FID with EINVAL; the call is
// repeated without it, and where that is refused too (an overlay with
// nfs_export=off answers EOPNOTSUPP) there is no generation.
func TestHandleGenerationRetriesWithoutFIDAndFailsClosed(t *testing.T) {
	var calls []int
	stubNameToHandleAt(t, func(_ int, _ string, flags int) (unix.FileHandle, int, error) {
		calls = append(calls, flags)
		if flags&atHandleFID != 0 {
			return unix.FileHandle{}, 0, unix.EINVAL
		}
		return unix.NewFileHandle(fileIDIno32Gen, mustHex(t, "0c000000 efbeadde")), 0, nil
	})
	g, err := handleGeneration(-1, 12, false)
	if err != nil || g.id.gen != 0xdeadbeef {
		t.Fatalf("got %+v %v", g, err)
	}
	if !slices.Equal(calls, []int{unix.AT_EMPTY_PATH | atHandleFID, unix.AT_EMPTY_PATH}) {
		t.Fatalf("flags tried = %#x", calls)
	}
	for _, e := range []error{unix.EINVAL, unix.EOPNOTSUPP, unix.ENOTSUP, unix.EBADF} {
		stubNameToHandleAt(t, func(int, string, int) (unix.FileHandle, int, error) { return unix.FileHandle{}, 0, e })
		if _, err := handleGeneration(-1, 12, false); !errors.Is(err, errNoGeneration) {
			t.Errorf("%v: err = %v, want errNoGeneration", e, err)
		}
	}
}

// shmWorkspace is a directory on tmpfs that needs no root (/dev/shm).
func shmWorkspace(t *testing.T) string {
	t.Helper()
	var st unix.Statfs_t
	if unix.Statfs("/dev/shm", &st) != nil || uint64(st.Type) != tmpfsSuperMagic { //nolint:gosec,unconvert // Type's width and sign differ across GOARCH
		t.Skip("/dev/shm is not tmpfs here")
	}
	dir, err := os.MkdirTemp("/dev/shm", "commandrun-f4-")
	if err != nil {
		t.Skipf("/dev/shm: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// shmemGeneration is the i_generation of a tmpfs file as the eBPF write
// hooks report it, read here from shmem's own handle layout {gen, ino_lo,
// ino_hi} without the package's decoder.
func shmemGeneration(t *testing.T, p string) uint32 {
	t.Helper()
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, p, 0)
	if err != nil {
		t.Skipf("name_to_handle_at on tmpfs: %v", err)
	}
	b := h.Bytes()
	if h.Type() != 1 || len(b) != 12 {
		t.Fatalf("tmpfs handle type %d len %d", h.Type(), len(b))
	}
	return binary.NativeEndian.Uint32(b)
}

// tmpfs keeps an i_generation and answers FS_IOC_GETVERSION with ENOTTY.
// A file the kernel wrote there is proven by the generation its handle
// carries; one whose handle cannot be read (a kernel that refuses both forms
// of name_to_handle_at) stays a product, unverified, for want of a
// generation; and a written dev and ino under another generation is another
// file.
func TestTmpfsProductIsBoundByItsHandleGeneration(t *testing.T) {
	for _, c := range []struct {
		name     string
		refuse   bool // name_to_handle_at answers EINVAL to every form
		otherGen bool // the write the trace saw was another incarnation
		proven   bool
		reason   string
		source   string
	}{
		{"handle read", false, false, true, "", genSourceHandle},
		{"handle refused (kernel before 6.5, no export ops)", true, false, false, unprovenNoGeneration, genSourceNone},
		{"another incarnation", false, true, false, unprovenGenerationMismatch, genSourceHandle},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := shmWorkspace(t)
			start := time.Now().Add(-time.Second)
			p := filepath.Join(dir, "out.bin")
			writeProduct(t, p, "on tmpfs")
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := fileIDOf(info)
			id.gen = shmemGeneration(t, p)
			if c.otherGen {
				id.gen++
			}
			if c.refuse {
				stubNameToHandleAt(t, func(int, string, int) (unix.FileHandle, int, error) {
					return unix.FileHandle{}, 0, unix.EINVAL
				})
			}
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build", writtenInodes: map[fileID]struct{}{id: {}},
				FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: len("on tmpfs")}}}}
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc}}
			rc.Summary = &TraceSummary{}
			rc.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF})
			if _, ok := rc.TraceOutputs()[p]; !ok {
				t.Fatal("the written file is not a product")
			}
			rc.recordProductsUnproven(nil)
			d := rc.Summary.Diagnostics
			if got := slices.Contains(rc.productsUnproven, p); got == c.proven {
				t.Fatalf("unproven = %v, want proven %v (by %v)", got, c.proven, d.ProductsUnverifiedBy)
			}
			if !c.proven {
				if d.ProductsUnverifiedBy[c.reason] != 1 {
					t.Fatalf("productsUnverifiedBy = %v, want {%s: 1}", d.ProductsUnverifiedBy, c.reason)
				}
				if _, ok := gapKinds(rc.Summary.Coverage)[GapProductsUnverified]; !ok {
					t.Fatalf("no %s gap: %+v", GapProductsUnverified, rc.Summary.Coverage.Gaps)
				}
			}
			if d.ProductsGenerationSource[c.source] != 1 || len(d.ProductsGenerationSource) != 1 {
				t.Fatalf("productsGenerationSource = %v, want {%s: 1}", d.ProductsGenerationSource, c.source)
			}
		})
	}
}
