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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A two-fd transfer must name BOTH files: the source as path and the
// destination as targetPath. A reader of the trace (Pushgate's build-reads
// accounting) refuses a transfer that names one side only, because bytes moved
// between files it cannot place. The kernel arguments are, per man 2:
//
//	copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)
//	splice(fd_in, off_in, fd_out, off_out, len, flags)
//	sendfile(out_fd, in_fd, offset, count)
//
// so the destination of copy_file_range is argument 2, not 1: argument 1 is
// off_in, a pointer (usually NULL), which resolved to fd 0 and no path. Every
// Go build records copy_file_range (the linker and the build cache copy
// archives that way), and on the 2026-11-09 training run all 24 of them had
// no targetPath.
func TestTwoFdTransfersNameBothSides(t *testing.T) {
	const (
		src, dst   = "/tmp/go-build1/b001/_pkg_.a", "/home/u/.cache/go-build/ab/ab12-a"
		fdA, fdB   = 9, 15
		secCopy    = 113
		secSplice  = 114
		secSendf   = 115
		nullOffset = 0
	)
	srcID := ebpf.FileIdentity{Dev: 0x10301, Ino: 300, Gen: 1}
	dstID := ebpf.FileIdentity{Dev: 0x10301, Ino: 400, Gen: 2}
	fds := map[int32]*ebpf.OpenatEvent{fdA: openOf(src, srcID), fdB: openOf(dst, dstID)}
	openAt := func(fd int32) *ebpf.OpenatEvent { return fds[fd] }
	hdr := ebpf.EventHeader{PID: 7, TGID: 7}

	for _, tc := range []struct {
		name         string
		nr           uint32
		args         [4]uint64
		wantSyscall  string
		wantSrc, dst string
	}{
		{"copy_file_range(fd_in, off_in, fd_out, off_out)", secCopy, [4]uint64{fdA, nullOffset, fdB, nullOffset}, "copy_file_range", src, dst},
		{"splice(fd_in, off_in, fd_out, off_out)", secSplice, [4]uint64{fdA, nullOffset, fdB, nullOffset}, "splice", src, dst},
		{"sendfile(out_fd, in_fd, offset, count)", secSendf, [4]uint64{fdB, fdA, nullOffset, 4096}, "sendfile", src, dst},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: tc.nr, Args: tc.args, Src: srcID, Dst: dstID}
			got := classifyEBPFSecurityEvent(ev, resolveSecurityFds(ev, openAt, nil))
			if got.Syscall != tc.wantSyscall {
				t.Fatalf("syscall = %q, want %q", got.Syscall, tc.wantSyscall)
			}
			if got.Path != tc.wantSrc {
				t.Errorf("path (source) = %q, want %q", got.Path, tc.wantSrc)
			}
			if got.TargetPath != tc.dst {
				t.Errorf("targetPath (destination) = %q, want %q", got.TargetPath, tc.dst)
			}
		})
	}
}

func openOf(path string, id ebpf.FileIdentity) *ebpf.OpenatEvent {
	return &ebpf.OpenatEvent{Path: path, Dev: id.Dev, Ino: id.Ino, Gen: id.Gen}
}

// A transfer is named by the files the kernel held behind its descriptors,
// not by the (pid, fd) pair's last open. A descriptor number is reused after
// a close, dup2'd over, or inherited from a process that opened it before the
// trace, so its last open in the table can be another file: the source of a
// copy_file_range read through a reused fd 9 was signed as /etc/hosts. The
// fd's last open names a side only when it opened that file; otherwise the
// side stays unnamed, as does one the BPF side could not read.
func TestTwoFdTransfersNameTheFileBehindAReusedFd(t *testing.T) {
	const (
		src, dst = "/tmp/go-build1/b001/_pkg_.a", "/home/u/.cache/go-build/ab/ab12-a"
		fdIn     = 9
		fdOut    = 15
	)
	srcID := ebpf.FileIdentity{Dev: 0x10301, Ino: 300, Gen: 1}
	dstID := ebpf.FileIdentity{Dev: 0x10301, Ino: 400, Gen: 2}
	unseen := ebpf.FileIdentity{Dev: 0x10301, Ino: 500, Gen: 3}
	// The fd table's last opens are other files: fd 9 was /etc/hosts and fd
	// 15 /tmp/old before both numbers were reused for the files transferred.
	fds := map[int32]*ebpf.OpenatEvent{
		fdIn:  openOf("/etc/hosts", ebpf.FileIdentity{Dev: 0x10301, Ino: 100, Gen: 1}),
		fdOut: openOf("/tmp/old", ebpf.FileIdentity{Dev: 0x10301, Ino: 200, Gen: 1}),
	}
	openAt := func(fd int32) *ebpf.OpenatEvent { return fds[fd] }
	byInode := map[ebpfInode]string{
		{dev: srcID.Dev, ino: srcID.Ino, gen: srcID.Gen}: src,
		{dev: dstID.Dev, ino: dstID.Ino, gen: dstID.Gen}: dst,
	}
	hdr := ebpf.EventHeader{PID: 7, TGID: 7}
	for _, tc := range []struct {
		name       string
		nr         uint32
		args       [4]uint64
		srcID      ebpf.FileIdentity
		dstID      ebpf.FileIdentity
		wantSrc    string
		wantTarget string
	}{
		{"copy_file_range through reused fds", ebpf.SecCopyFileRange, [4]uint64{fdIn, 0, fdOut, 0}, srcID, dstID, "", ""},
		{"splice through reused fds", ebpf.SecSplice, [4]uint64{fdIn, 0, fdOut, 0}, srcID, dstID, "", ""},
		{"sendfile through reused fds", ebpf.SecSendfile, [4]uint64{fdOut, fdIn, 0, 4096}, srcID, dstID, "", ""},
		{"a destination the trace never saw opened stays unnamed", ebpf.SecCopyFileRange, [4]uint64{fdIn, 0, fdOut, 0}, srcID, unseen, "", ""},
		{"a descriptor the BPF side could not read names nothing", ebpf.SecSplice, [4]uint64{fdIn, 0, fdOut, 0}, ebpf.FileIdentity{}, ebpf.FileIdentity{}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: tc.nr, Args: tc.args, Src: tc.srcID, Dst: tc.dstID}
			got := classifyEBPFSecurityEvent(ev, resolveSecurityFds(ev, openAt, byInode))
			if got.Path != tc.wantSrc {
				t.Errorf("path (source) = %q, want %q", got.Path, tc.wantSrc)
			}
			if got.TargetPath != tc.wantTarget {
				t.Errorf("targetPath (destination) = %q, want %q", got.TargetPath, tc.wantTarget)
			}
		})
	}
}

// Round-3 review scenario (#17125): the source descriptor was inherited, so
// the trace has no open recorded for it, and the build opened file A on
// another descriptor. Another thread can dup2 file B over the source between
// the probe's sample (A) and the kernel's fdget. Naming the side from the
// trace's open of A would sign A as the source of a transfer that read B,
// where main left the inherited fd unnamed. A side is named only by the fd's
// own last open of the sampled file; otherwise it stays empty.
func TestTransferSideWithNoRecordedOpenAtTheFdStaysUnnamed(t *testing.T) {
	const fdIn, fdOut = 3, 15
	fileA := ebpf.FileIdentity{Dev: 0x10301, Ino: 300, Gen: 1}
	dst := ebpf.FileIdentity{Dev: 0x10301, Ino: 400, Gen: 2}
	fds := map[int32]*ebpf.OpenatEvent{
		7:     openOf("/src/a.go", fileA), // A opened separately, on fd 7
		fdOut: openOf("/out/b.o", dst),
	}
	openAt := func(fd int32) *ebpf.OpenatEvent { return fds[fd] }
	byInode := map[ebpfInode]string{{dev: fileA.Dev, ino: fileA.Ino, gen: fileA.Gen}: "/src/a.go"}
	ev := &ebpf.SecurityEvent{
		EventHeader: ebpf.EventHeader{PID: 7, TGID: 7},
		SyscallNr:   ebpf.SecSendfile,
		Args:        [4]uint64{fdOut, fdIn, 0, 4096},
		Src:         fileA,
		Dst:         dst,
	}
	got := resolveSecurityFds(ev, openAt, byInode)
	if got.Primary != "" {
		t.Errorf("source = %q, want unnamed: fd %d has no recorded open, so the sampled identity is unverified", got.Primary, fdIn)
	}
	if got.Secondary != "/out/b.o" {
		t.Errorf("destination = %q, want /out/b.o (the fd's own last open of that file)", got.Secondary)
	}
}
