// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux && (amd64 || arm64)

package commandrun

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A write is evidence about the file the kernel wrote, which is the file its
// descriptor named when the kernel looked it up: after the entry stop, before
// the exit stop. A task sharing the descriptor table can put another file on
// the number in between (dup2, dup3, close and reopen, or io_uring, which no
// syscall stop sees). Then the file named at entry was not written, and
// recording it as written would make an input the build never touched a
// proven product. These drive the ptrace handlers against this test
// process's own descriptors, so the kernel's view is real and the
// interleaving is exact.
func TestPtraceWriteIsNotAttributedThroughAReplacedDescriptor(t *testing.T) {
	sys := uint64(unix.SYS_WRITE)
	for _, tc := range []struct {
		name string
		// beforeEntry runs before the write's entry stop, between after it
		// and before its exit stop.
		between      func(p *ptraceContext, fd, other int, sib int)
		beforeEntry  func(p *ptraceContext, fd int, sib int)
		wantAttached bool
	}{
		{name: "nothing touches the descriptor", wantAttached: true},
		{name: "a sibling dup2s another file onto it (its entry stop seen)",
			between: func(p *ptraceContext, fd, other, sib int) {
				p.noteFDMutation(sib, fdRange{lo: uint64(fd), hi: uint64(fd)})
				if err := unix.Dup2(other, fd); err != nil {
					panic(err)
				}
			}},
		{name: "the descriptor is replaced with no syscall stop (io_uring)",
			between: func(p *ptraceContext, fd, other, _ int) {
				if err := unix.Dup2(other, fd); err != nil {
					panic(err)
				}
			}},
		{name: "a sibling's dup2 entered before the write and runs during it",
			beforeEntry: func(p *ptraceContext, fd, sib int) {
				p.noteFDMutation(sib, fdRange{lo: uint64(fd), hi: uint64(fd)})
			},
			between: func(p *ptraceContext, fd, other, _ int) {
				if err := unix.Dup2(other, fd); err != nil {
					panic(err)
				}
			}},
		{name: "io_uring in use: replaced and put back with no syscall stop",
			beforeEntry: func(p *ptraceContext, _, _ int) { p.ioUringUntraced = 1 },
			between: func(p *ptraceContext, fd, other, _ int) {
				tmp, err := unix.Dup(fd)
				if err != nil {
					panic(err)
				}
				_ = unix.Dup2(other, fd)
				_ = unix.Dup2(tmp, fd)
				_ = unix.Close(tmp)
			}},
		{name: "io_uring in use: nothing seen touching the descriptor",
			beforeEntry: func(p *ptraceContext, _, _ int) { p.ioUringUntraced = 1 }},
		{name: "replaced, then put back before the exit stop",
			between: func(p *ptraceContext, fd, other, sib int) {
				p.noteFDMutation(sib, fdRange{lo: uint64(fd), hi: uint64(fd)})
				// The kernel wrote the other file; the number names the
				// claimed one again by the exit stop.
				tmp, err := unix.Dup(fd)
				if err != nil {
					panic(err)
				}
				_ = unix.Dup2(other, fd)
				_ = unix.Dup2(tmp, fd)
				_ = unix.Close(tmp)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := realDir(t)
			claimed := filepath.Join(dir, "input.db")
			other := filepath.Join(dir, "scratch.bin")
			for _, f := range []string{claimed, other} {
				if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cf, err := unix.Open(claimed, unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			of, err := unix.Open(other, unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(cf); _ = unix.Close(of) })

			self := os.Getpid()
			sib := self + 1<<22 // a thread of this process, as the tracer knows it
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self, sib: self}}
			if tc.beforeEntry != nil {
				tc.beforeEntry(p, cf, sib)
			}
			p.keepFDWrite(self, cf)
			if tc.between != nil {
				tc.between(p, cf, of, sib)
			}
			p.handleWriteExit(self, openFamilyExitRegs(sys, 5))

			rec := p.processes[self]
			counted := false
			if rec != nil && rec.FileOps != nil {
				for _, w := range rec.FileOps.Writes {
					if w.Path == claimed && w.Bytes > 0 {
						counted = true
					}
				}
			}
			inode := false
			if rec != nil {
				id := idOf(t, claimed)
				for w := range rec.writtenInodes {
					if w.dev == id.dev && w.ino == id.ino {
						inode = true
					}
				}
			}
			if tc.wantAttached {
				if !counted || !inode {
					t.Fatalf("a write through an untouched descriptor was not attributed: bytes %v, inode %v", counted, inode)
				}
				return
			}
			if counted || inode {
				t.Fatalf("a write through a replaced descriptor was attributed to %s: bytes %v, inode %v", claimed, counted, inode)
			}
			if p.namesUnproven == 0 {
				t.Errorf("the ambiguous write was not counted (namesUnproven = 0)")
			}
		})
	}
}

// A file unlinked and made again at the same name is another file, even when
// it gets the same descriptor number and the same inode number: its
// generation and birth time are new. A write to the second one must be
// recorded as the second one, or the output, given an old mtime after it was
// written, is dropped although the trace saw it written.
func TestPtraceWriteToARecreatedFileRecordsTheNewFile(t *testing.T) {
	sys := uint64(unix.SYS_WRITE)
	dir := realDir(t)
	out := filepath.Join(dir, "out.bin")
	self := os.Getpid()
	p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{self: self}}

	open := func() int {
		fd, err := unix.Open(out, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	write := func(fd int) {
		if _, err := unix.Write(fd, []byte("output")); err != nil {
			t.Fatal(err)
		}
		p.keepFDWrite(self, fd)
		p.handleWriteExit(self, openFamilyExitRegs(sys, 6))
	}
	fd := open()
	write(fd)
	first := idOf(t, out)
	// Make it again until the filesystem hands back the same inode number,
	// on the same descriptor number.
	reused := false
	for i := 0; i < 64 && !reused; i++ {
		// Past a tick of the coarse clock that stamps birth times, so the
		// new file's differs from the first one's.
		time.Sleep(20 * time.Millisecond)
		_ = unix.Close(fd)
		if err := os.Remove(out); err != nil {
			t.Fatal(err)
		}
		nfd := open()
		if nfd != fd {
			if err := unix.Dup2(nfd, fd); err != nil {
				t.Fatal(err)
			}
			_ = unix.Close(nfd)
		}
		reused = idOf(t, out).ino == first.ino
	}
	if !reused {
		t.Skip("the filesystem did not reuse the inode number")
	}
	write(fd)
	_ = unix.Close(fd)
	old := time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(out, old, old); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Minute)
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start, Processes: p.procInfoArray()}
	if _, ok := rc.TraceOutputs()[out]; !ok {
		t.Fatalf("the written, recreated file is not a product")
	}
	checkWrittenStanding(t, rc, out)
}
