// jade:ring merge-queue
// Copyright 2026 The Rookery Contributors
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

//go:build linux

package commandrun

// io_uring opens. IORING_OP_OPENAT reaches the kernel's open path with no
// open syscall: the ring is submitted through io_uring_enter, and the open
// runs either inline in the submitting task or on an io-wq worker thread.
// The eBPF tracer has no probe for either, so the file was missing from the
// trace while the files dimension read complete (tbharn DEV baseline on
// 5a86e82b04: 4 of 4 io-uring cases SILENT_LOSS and FALSE_COMPLETE). The open
// witness (fexit/vfs_open and fexit/finish_open) sees both: a worker hit is counted in
// openWitnessIoWorker and reported as io-uring-untraced, an inline hit in
// openWitnessUnrecorded and reported as opens-unrecorded. Either way the
// files dimension is incomplete and the gap counts every file. The ring is
// driven with raw syscalls so the tracee needs no liburing.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ioUringOpenEnv = "COMMANDRUN_TEST_IO_URING_OPEN_DIR"
	ioUringOpenN   = 4

	sysIoUringSetup = 425 // the same number on every arch that has io_uring
	sysIoUringEnter = 426

	ioringOpOpenat       = 18
	ioringOffSqRing      = 0
	ioringOffCqRing      = 0x8000000
	ioringOffSqes        = 0x10000000
	ioringEnterGetevents = 1
	ioringFeatSingleMmap = 1
	ioringSetupNoSqarray = 1 << 16
	ioringParamsSize     = 120
)

// ioUringParams is struct io_uring_params (include/uapi/linux/io_uring.h).
type ioUringParams struct {
	sqEntries, cqEntries, flags, sqThreadCPU, sqThreadIdle, features, wqFd uint32
	resv                                                                   [3]uint32
	sqOff                                                                  ioSqringOffsets
	cqOff                                                                  ioCqringOffsets
}

type ioSqringOffsets struct {
	head, tail, ringMask, ringEntries, flags, dropped, array, resv1 uint32
	userAddr                                                        uint64
}

type ioCqringOffsets struct {
	head, tail, ringMask, ringEntries, overflow, cqes, flags, resv1 uint32
	userAddr                                                        uint64
}

// ioUringSqe is struct io_uring_sqe for IORING_OP_OPENAT: fd is the dirfd,
// addr the pathname, openFlags (the "rw_flags" union slot) the open flags and
// len the mode.
type ioUringSqe struct {
	opcode    uint8
	flags     uint8
	ioprio    uint16
	fd        int32
	off       uint64
	addr      uint64
	len       uint32
	openFlags uint32
	userData  uint64
	bufIndex  uint16
	personal  uint16
	spliceFd  int32
	pad       [2]uint64
}

type ioUringCqe struct {
	userData uint64
	res      int32
	flags    uint32
}

func init() {
	if dir := os.Getenv(ioUringOpenEnv); dir != "" {
		os.Exit(ioUringOpenTracee(dir))
	}
}

// ioUringOpenTracee opens dir/uring0..uringN-1 through IORING_OP_OPENAT, one
// submission at a time, and closes each descriptor. Exit codes name the
// failing step; 20 means io_uring is unavailable (EPERM, ENOSYS), and 21
// any other io_uring_setup errno, which is a failure, not an absence.
func ioUringOpenTracee(dir string) int {
	var p ioUringParams
	if unsafe.Sizeof(p) != ioringParamsSize {
		return 30
	}
	fd, _, e := syscall.Syscall(sysIoUringSetup, 4, uintptr(unsafe.Pointer(&p)), 0)
	if e == syscall.EPERM || e == syscall.ENOSYS {
		return 20
	}
	if e != 0 {
		fmt.Fprintf(os.Stderr, "io_uring_setup: %v\n", e)
		return 21
	}
	ring := int(fd)
	sqSize := int(p.sqOff.array) + int(p.sqEntries)*4
	cqSize := int(p.cqOff.cqes) + int(p.cqEntries)*16
	if p.features&ioringFeatSingleMmap != 0 && cqSize > sqSize {
		sqSize = cqSize
	}
	sq, err := unix.Mmap(ring, ioringOffSqRing, sqSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return 21
	}
	cq := sq
	if p.features&ioringFeatSingleMmap == 0 {
		if cq, err = unix.Mmap(ring, ioringOffCqRing, cqSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE); err != nil {
			return 22
		}
	}
	sqes, err := unix.Mmap(ring, ioringOffSqes, int(p.sqEntries)*int(unsafe.Sizeof(ioUringSqe{})), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return 23
	}
	u32 := func(b []byte, off uint32) *uint32 { return (*uint32)(unsafe.Pointer(&b[off])) }
	sqTail, sqMask := u32(sq, p.sqOff.tail), *u32(sq, p.sqOff.ringMask)
	cqHead, cqMask := u32(cq, p.cqOff.head), *u32(cq, p.cqOff.ringMask)

	paths := make([][]byte, ioUringOpenN)
	for i := range paths {
		paths[i] = append([]byte(filepath.Join(dir, "uring"+string(rune('0'+i)))), 0)
	}
	for i := range paths {
		tail := *sqTail
		idx := tail & sqMask
		sqe := (*ioUringSqe)(unsafe.Pointer(&sqes[idx*uint32(unsafe.Sizeof(ioUringSqe{}))]))
		*sqe = ioUringSqe{opcode: ioringOpOpenat, fd: unix.AT_FDCWD, addr: uint64(uintptr(unsafe.Pointer(&paths[i][0]))),
			openFlags: unix.O_RDONLY, userData: uint64(i)}
		*u32(sq, p.sqOff.array+idx*4) = idx
		*sqTail = tail + 1 // the kernel reads tail with a barrier; the store is sequentially consistent on x86 and arm64 for this test
		n, _, e := syscall.Syscall6(sysIoUringEnter, uintptr(ring), 1, 1, ioringEnterGetevents, 0, 0)
		if e != 0 || n != 1 {
			return 24
		}
		head := *cqHead
		cqe := (*ioUringCqe)(unsafe.Pointer(&cq[p.cqOff.cqes+(head&cqMask)*16]))
		if cqe.res < 0 || cqe.userData != uint64(i) {
			return 25
		}
		*cqHead = head + 1
		_ = unix.Close(int(cqe.res))
	}
	_ = unix.Close(ring)
	return 0
}

// An io_uring open is not an open syscall, so no probe records it; the
// witness must count every one as a files gap, never leave files complete.
func TestEBPFIoUringOpensAreAFilesGap(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("io_uring numbers are known for amd64 and arm64")
	}
	dir := t.TempDir()
	for i := 0; i < ioUringOpenN; i++ {
		if err := os.WriteFile(filepath.Join(dir, "uring"+string(rune('0'+i))), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rc := ebpfRace(t, ioUringOpenEnv, dir)
	switch rc.ExitCode {
	case 0:
	case 20:
		t.Skip("io_uring is unavailable to this process (EPERM or ENOSYS)")
	default:
		t.Fatalf("tracee exit %d: the io_uring open sequence failed", rc.ExitCode)
	}
	if rc.Summary == nil || rc.Summary.Coverage == nil {
		t.Fatal("no coverage")
	}
	d := rc.Summary.Diagnostics
	if !d.OpenWitnessAttached {
		// No witness (fexit unsupported here): the opens cannot be counted,
		// so the trace must say so with opens-unwitnessed and an incomplete
		// files dimension; that is still not a false complete.
		if _, ok := pnrCoverageHas(rc, GapOpensUnwitnessed); !ok {
			t.Errorf("open witness not attached and no %s gap: io_uring opens are silently uncounted", GapOpensUnwitnessed)
		}
		if rc.Summary.Coverage.Dimensions == nil || rc.Summary.Coverage.Dimensions.Files.Complete {
			t.Errorf("files dimension complete with no open witness and %d io_uring opens: a false complete", ioUringOpenN)
		}
		return
	}
	got := recordedOpens(rc)
	recorded := 0
	for i := 0; i < ioUringOpenN; i++ {
		real, _ := filepath.EvalSymlinks(dir)
		if got[filepath.Join(real, "uring"+string(rune('0'+i)))] {
			recorded++
		}
	}
	t.Logf("io_uring opens: %d recorded of %d; witness io worker %d, unrecorded %d, in window %d",
		recorded, ioUringOpenN, d.OpenWitnessIOWorker, d.OpenWitnessUnrecorded, d.OpenWitnessInWindow)
	lost := uint64(ioUringOpenN - recorded)
	if lost == 0 {
		return // recorded after all: no gap owed
	}
	// Every lost open is counted once, as a worker hit (io-uring-untraced) or
	// an inline one (opens-unrecorded): the gaps cover at least the lost files.
	var covered uint64
	for _, kind := range []string{GapIOUringUntraced, GapOpensUnrecorded} {
		if g, ok := pnrCoverageHas(rc, kind); ok {
			covered += g.Count
		}
	}
	if covered < lost {
		t.Errorf("%d io_uring opens lost but the files gaps count only %d (io worker %d, unrecorded %d): silent loss",
			lost, covered, d.OpenWitnessIOWorker, d.OpenWitnessUnrecorded)
	}
	if rc.Summary.Coverage.Dimensions == nil || rc.Summary.Coverage.Dimensions.Files.Complete {
		t.Errorf("files dimension complete with %d io_uring opens unrecorded: a false complete", lost)
	}
}
