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
	"slices"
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
		recordEBPFWrite(pctx, &ebpf.WriteEvent{EventHeader: hdr, FD: 5, Bytes: bytes}, path, fileID{})
	}
	perm := func(pctx *ptraceContext, path string, f fileID) {
		ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: ebpf.SecWritePerm, Dev: f.dev, Gen: f.gen}
		ev.Args[3] = f.ino
		recordEBPFWritePermission(pctx, ev, path)
	}
	// wrote is the event a write path's fexit emits; the BPF side emits
	// none when the call returned <= 0, and userspace refuses one too.
	wrote := func(pctx *ptraceContext, f fileID, ret uint64, op uint64) {
		ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: ebpf.SecWrote, Dev: f.dev, Gen: f.gen}
		ev.Args[0], ev.Args[1], ev.Args[2], ev.Args[3] = ret, op, ^uint64(0), f.ino
		recordEBPFWrote(pctx, ev)
	}
	// mmap is a file-backed mapping event (the kernel's struct file).
	mmap := func(pctx *ptraceContext, f fileID, prot, flags uint64) {
		ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: ebpfSecMmap, Dev: f.dev, Gen: f.gen}
		ev.Args[0], ev.Args[1], ev.Args[2], ev.Args[3] = prot, flags, 5, f.ino
		recordEBPFMappedWrite(pctx, ev)
	}
	const protRead, protWrite, mapShared, mapPrivate = 1, 2, 1, 2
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
			wrote(pctx, f.idA, 0, ebpf.WroteWrite)
		}, false, false},
		{"failed write (asked 4096, returned -ENOSPC)", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			write(pctx, f.a, 4096)
		}, false, false},
		{"ftruncate, or fallocate keeping the size (permission check, no write)", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
		}, false, false},
		{"fallocate that punched, zeroed or grew A (the kernel changed its bytes)", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			wrote(pctx, f.idA, 4096, ebpf.WroteFallocate)
		}, true, false},
		{"writev, copy_file_range, sendfile or splice that moved nothing", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			for _, op := range []uint64{ebpf.WroteWritev, ebpf.WroteCopyFileRange, ebpf.WroteSpliceDirect, ebpf.WroteSplice} {
				wrote(pctx, f.idA, 0, op)
			}
		}, false, false},
		{"writev that moved bytes to A", func(pctx *ptraceContext, f files) {
			wrote(pctx, f.idA, 4096, ebpf.WroteWritev)
		}, true, false},
		{"copy_file_range into A", func(pctx *ptraceContext, f files) {
			wrote(pctx, f.idA, 4096, ebpf.WroteCopyFileRange)
		}, true, false},
		{"sendfile into A", func(pctx *ptraceContext, f files) {
			wrote(pctx, f.idA, 4096, ebpf.WroteSpliceDirect)
		}, true, false},
		{"splice from a pipe into A", func(pctx *ptraceContext, f files) {
			wrote(pctx, f.idA, 4096, ebpf.WroteSplice)
		}, true, false},
		{"shared writable mapping of A (lld, gold, mold)", func(pctx *ptraceContext, f files) {
			mmap(pctx, f.idA, protRead|protWrite, mapShared)
		}, true, false},
		{"private writable mapping of A", func(pctx *ptraceContext, f files) {
			mmap(pctx, f.idA, protRead|protWrite, mapPrivate)
		}, false, false},
		{"shared read-only mapping of A", func(pctx *ptraceContext, f files) {
			mmap(pctx, f.idA, protRead, mapShared)
		}, false, false},
		{"dup2(B's fd, A's fd), then write", func(pctx *ptraceContext, f files) {
			write(pctx, f.a, 4096) // the stale open cache names A
			perm(pctx, f.b, f.idB)
			wrote(pctx, f.idB, 4096, ebpf.WroteWrite)
		}, false, true},
		{"dup3(B's fd, A's fd, O_CLOEXEC), then write", func(pctx *ptraceContext, f files) {
			write(pctx, f.a, 4096)
			perm(pctx, f.b, f.idB)
			wrote(pctx, f.idB, 4096, ebpf.WroteWrite)
		}, false, true},
		{"close_range over A's fd, F_DUPFD B onto it, then write", func(pctx *ptraceContext, f files) {
			write(pctx, f.a, 4096)
			wrote(pctx, f.idB, 4096, ebpf.WroteWrite)
		}, false, true},
		{"a write that moved bytes to A", func(pctx *ptraceContext, f files) {
			perm(pctx, f.a, f.idA)
			write(pctx, f.a, 4096)
			wrote(pctx, f.idA, 4096, ebpf.WroteWrite)
		}, true, false},
	} {
		for _, renamed := range []bool{false, true} {
			name := c.name + "/A in place"
			if renamed {
				name = c.name + "/A renamed to out"
			}
			t.Run(name, func(t *testing.T) {
				start := lagNow()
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

// Files decide only when every write path reports the file it wrote. A
// kernel missing any of those hooks would leave a product written that way
// with no evidence, so the run falls back to names (nothing is dropped) and
// says which hooks were missing.
func TestFilesDecideOnlyWhenEveryWritePathIsHooked(t *testing.T) {
	all := ebpf.WriteHookPrograms()
	if len(all) < 5 {
		t.Fatalf("write hooks = %v, want write, writev, copy_file_range, sendfile and splice", all)
	}
	if got := writeHooksMissing(all); len(got) != 0 {
		t.Fatalf("all hooks attached but missing = %v", got)
	}
	for i, drop := range all {
		attached := append(append([]string{}, all[:i]...), all[i+1:]...)
		got := writeHooksMissing(attached)
		if len(got) != 1 || got[0] != drop {
			t.Errorf("without %s: missing = %v", drop, got)
		}
	}
	if got := writeHooksMissing(nil); len(got) != len(all) {
		t.Errorf("no hooks: missing = %v", got)
	}
}

// With a hook missing, a counted write by name still makes a product, and
// the attestation names the gap.
func TestAMissingWriteHookFallsBackToNamesVisibly(t *testing.T) {
	start := lagNow()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "a.bin")
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: p[0], Bytes: countedWrite}}, nil))
	rc.setWriteHooks(ebpf.WriteHookPrograms()[1:], nil)
	if rc.writtenFilesSeen {
		t.Fatal("files decide with a write hook missing")
	}
	if len(rc.writeHooksMissing) != 1 {
		t.Fatalf("gap not recorded: %v", rc.writeHooksMissing)
	}
	if _, ok := rc.TraceOutputs()[p[0]]; !ok {
		t.Fatal("a product written by name was dropped while a write hook was missing")
	}
}

// Files decide on the five byte-counting hooks. A missing channel hook is
// named and leaves files deciding. A channel hook whose function this kernel
// lacks and whose writes go through another hook (backing_file_write_iter
// before 6.8) is not applicable: neither missing nor a gap, listed apart. A
// required hook is never excused that way.
func TestChannelHooksAreNamedAndOnlyNotInKernelIsExcused(t *testing.T) {
	const iter, backing = "fexit_vfs_iter_write", "fexit_backing_file_write_iter"
	all := ebpf.WriteHookPrograms()
	without := func(drop ...string) []string {
		var out []string
		for _, h := range all {
			if !slices.Contains(drop, h) {
				out = append(out, h)
			}
		}
		return out
	}
	for _, c := range []struct {
		name               string
		attached, notInKer []string
		seen               bool
		missing, excused   []string
	}{
		{"every hook attached", all, nil, true, nil, nil},
		{"backing_file_write_iter not in the kernel (before 6.8)", without(backing), []string{backing}, true, nil, []string{backing}},
		{"backing_file_write_iter in the kernel, not attached", without(backing), nil, true, []string{backing}, nil},
		{"vfs_iter_write not attached", without(iter), nil, true, []string{iter}, nil},
		{"a required hook claimed not in the kernel", without("fexit_vfs_write"), []string{"fexit_vfs_write"}, false, []string{"fexit_vfs_write"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := &CommandRun{}
			rc.setWriteHooks(c.attached, c.notInKer)
			if rc.writtenFilesSeen != c.seen {
				t.Errorf("writtenFilesSeen = %v, want %v", rc.writtenFilesSeen, c.seen)
			}
			if !slices.Equal(rc.writeHooksMissing, c.missing) {
				t.Errorf("missing = %v, want %v", rc.writeHooksMissing, c.missing)
			}
			if !slices.Equal(rc.writeHooksNotInKernel, c.excused) {
				t.Errorf("not in kernel = %v, want %v", rc.writeHooksNotInKernel, c.excused)
			}
			cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF,
				Diagnostics: TraceDiagnostics{EBPFWriteHooksMissing: rc.writeHooksMissing, EBPFWriteHooksNotInKernel: rc.writeHooksNotInKernel}})
			if _, gap := gapKinds(cov)[GapWriteHooksMissing]; gap != (len(c.missing) > 0) {
				t.Errorf("%s gap = %v with missing %v", GapWriteHooksMissing, gap, c.missing)
			}
		})
	}
}

// Only the byte-counting write paths decide whether files decide. A missing
// channel hook (truncation, reflink, the real file under overlayfs) loses its
// channel, not the whole written-files mode, and is named beside any missing
// required hook.
func TestSetWriteHooksTurnsFilesOffOnlyForARequiredHook(t *testing.T) {
	all := ebpf.WriteHookPrograms()
	required := ebpf.RequiredWriteHookPrograms()
	isRequired := make(map[string]bool, len(required))
	for _, h := range required {
		isRequired[h] = true
	}
	var channels []string
	for _, h := range all {
		if !isRequired[h] {
			channels = append(channels, h)
		}
	}
	if len(channels) != 5 {
		t.Fatalf("channel hooks = %v, want do_truncate and notify_change, clone, iter_write and backing_file", channels)
	}
	without := func(drop ...string) []string {
		var out []string
		for _, h := range all {
			if !slices.Contains(drop, h) {
				out = append(out, h)
			}
		}
		return out
	}
	for _, c := range []struct {
		name     string
		attached []string
		seen     bool
		missing  []string
	}{
		{"every hook", all, true, nil},
		{"a required hook missing", without(required[0]), false, []string{required[0]}},
		{"one channel hook missing", without(channels[1]), true, []string{channels[1]}},
		{"every channel hook missing", required, true, channels},
		{"a channel and a required hook missing", without(required[2], channels[0]), false, []string{required[2], channels[0]}},
		{"nothing attached", nil, false, all},
	} {
		t.Run(c.name, func(t *testing.T) {
			var rc CommandRun
			rc.setWriteHooks(c.attached, nil)
			if rc.writtenFilesSeen != c.seen {
				t.Errorf("writtenFilesSeen = %v, want %v", rc.writtenFilesSeen, c.seen)
			}
			if !slices.Equal(rc.writeHooksMissing, c.missing) {
				t.Errorf("writeHooksMissing = %v, want %v", rc.writeHooksMissing, c.missing)
			}
		})
	}
}
