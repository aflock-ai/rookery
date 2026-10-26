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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// What a traced command can do to a file without changing its bytes, and what
// each leaves in the eBPF event stream: a write record from the entry kprobe
// (the count asked for, named through the (pid, fd) open cache), a
// write-permission event (security_file_permission, before any byte moves),
// and a wrote event only where vfs_write returned > 0, naming the struct file
// the kernel wrote. Every row runs against two layouts of an untouched file A
// whose mtime sits inside the coarse-clock lag window: A still at the name the
// events used, and A renamed to out (#15680). Only a write that moved bytes to
// A may make A a product; a write that moved bytes to B makes B one, never A.
func TestOnlyBytesTheKernelWroteMakeAFileAProduct(t *testing.T) {
	const pid = 7
	hdr := ebpf.EventHeader{PID: pid, TGID: pid}
	write := func(pctx *ptraceContext, path string, bytes uint64) {
		recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: 5, Bytes: bytes}, path)
	}
	perm := func(pctx *ptraceContext, path string, f fileID) {
		ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: ebpf.SecWritePerm, Dev: f.dev, Gen: f.gen}
		ev.Args[3] = f.ino
		recordEBPFWritePermission(pctx, ev, path)
	}
	wrote := func(pctx *ptraceContext, f fileID, ret uint64) {
		ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: ebpf.SecWrote, Dev: f.dev, Gen: f.gen}
		ev.Args[0], ev.Args[2], ev.Args[3] = ret, ^uint64(0), f.ino
		recordEBPFWrote(pctx, ev)
	}
	type files struct {
		a, b     string // the names the events use for A and B
		idA, idB fileID
	}
	for _, c := range []struct {
		name           string
		events         func(pctx *ptraceContext, f files)
		admitA, admitB bool
	}{
		{"open O_WRONLY, no write", func(*ptraceContext, files) {}, false, false},
		{"zero-length write", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			write(pctx, f.a, 0)
			wrote(pctx, f.idA, 0) // BPF emits none for ret 0; userspace refuses it too
		}, false, false},
		{"failed write (asked 4096, returned -ENOSPC)", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			write(pctx, f.a, 4096)
		}, false, false},
		{"fallocate or ftruncate (permission check, no write)", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
		}, false, false},
		{"writev, copy_file_range, sendfile or splice (no vfs_write)", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			write(pctx, f.a, 0)
		}, false, false},
		{"dup2(B's fd, A's fd), then write", func(pctx *ptraceContext, f files) {
			write(pctx, f.a, 4096) // the stale open cache names A
			perm(pctx, f.b, f.idB)
			wrote(pctx, f.idB, 4096)
		}, false, true},
		{"dup3(B's fd, A's fd, O_CLOEXEC), then write", func(pctx *ptraceContext, f files) {
			write(pctx, f.a, 4096)
			perm(pctx, f.b, f.idB)
			wrote(pctx, f.idB, 4096)
		}, false, true},
		{"close_range over A's fd, F_DUPFD B onto it, then write", func(pctx *ptraceContext, f files) {
			write(pctx, f.a, 4096)
			wrote(pctx, f.idB, 4096)
		}, false, true},
		{"a write that moved bytes to A", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			write(pctx, f.a, 4096)
			wrote(pctx, f.idA, 4096)
		}, true, false},
	} {
		for _, renamed := range []bool{false, true} {
			name := c.name + "/A in place"
			if renamed {
				name = c.name + "/A renamed to out"
			}
			t.Run(name, func(t *testing.T) {
				start := time.Now()
				dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "a.bin", "b.bin")
				f := files{a: p[0], b: p[1], idA: idOf(t, p[0]), idB: idOf(t, p[1])}
				atExit := f.a
				pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
				c.events(pctx, f)
				proc := ProcessInfo{ProcessID: pid}
				if got := pctx.processes[pid]; got != nil {
					proc = *got
				}
				if proc.FileOps == nil {
					proc.FileOps = &FileActivity{}
				}
				// Both were opened for write: an O_WRONLY open is a 0-byte write
				// record, which makes each a write path and proves nothing.
				proc.FileOps.Writes = append(proc.FileOps.Writes, FileWrite{Path: f.a}, FileWrite{Path: f.b})
				if renamed {
					atExit = filepath.Join(dir, "out.bin")
					if err := os.Rename(f.a, atExit); err != nil {
						t.Fatal(err)
					}
					proc.FileOps.Renames = append(proc.FileOps.Renames, FileRename{OldPath: f.a, NewPath: atExit})
				}
				rc := lagRun(dir, start, []ProcessInfo{proc})
				out := rc.TraceOutputs()
				if _, ok := out[atExit]; ok != c.admitA {
					t.Errorf("A (%s) admitted = %v, want %v: %v", filepath.Base(atExit), ok, c.admitA, out)
				}
				if _, ok := out[f.b]; ok != c.admitB {
					t.Errorf("B admitted = %v, want %v: %v", ok, c.admitB, out)
				}
			})
		}
	}
}
