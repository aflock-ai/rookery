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
	fds := map[int32]string{fdA: src, fdB: dst}
	lookup := func(fd int32) string { return fds[fd] }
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
			ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: tc.nr, Args: tc.args}
			got := classifyEBPFSecurityEvent(ev, resolveSecurityFds(ev, lookup))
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
