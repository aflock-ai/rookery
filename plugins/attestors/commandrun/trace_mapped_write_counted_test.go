// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package commandrun

import (
	"path/filepath"
	"testing"
	"time"
)

// A store through a MAP_SHARED mapping changes the file with no write(2) for
// any probe to count, so the file has only an open-for-write record (0 bytes)
// and a mtime the coarse clock may stamp a tick before the trace started
// (#15639, #15678). The kernel allows a writable shared mapping only on a file
// opened for writing, so "shared mapping of a path the command opened for
// write" is the evidence that the bytes may have changed, and the path is
// judged against the coarse start like a counted write. A private mapping
// never reaches the file, and a shared mapping of a file the command did not
// open for write cannot write it.

const (
	protRead    = 0x1
	protWrite   = 0x2
	mapShared   = 0x1
	mapPrivate  = 0x2
	mappedProbe = 3 // fd the event carries; the path is what is read
)

func mmapProc(path string, prot, flags int, writes ...FileWrite) []ProcessInfo {
	return []ProcessInfo{{
		ProcessID:     1,
		Program:       "/usr/bin/cc",
		FileOps:       &FileActivity{Writes: writes},
		SyscallEvents: []SyscallEvent{{Syscall: "mmap", Path: path, Args: []int{mappedProbe, prot, flags}}},
	}}
}

func TestSharedMappingOfAWriteOpenedFileIsAProductInTheLagWindow(t *testing.T) {
	for _, c := range []struct {
		name string
		prot int
	}{
		{"read and write", protRead | protWrite},
		{"write only", protWrite},
		{"none, upgraded by mprotect", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			start := lagNow()
			dir, path := clockWorkspace(t, "mapped.bin", start.Add(-500*time.Microsecond))
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: lagCoarse(start),
				Processes: mmapProc(path, c.prot, mapShared, FileWrite{Path: path})}
			if _, ok := rc.TraceOutputs()[path]; !ok {
				t.Fatalf("a shared mapping of a write-opened file (mtime inside the lag window) was dropped: %v", rc.TraceOutputs())
			}
		})
	}
}

func TestMappingThatCannotWriteTheFileStaysStrict(t *testing.T) {
	for _, c := range []struct {
		name   string
		flags  int
		opened bool
	}{
		{"private mapping of a write-opened file", mapPrivate, true},
		{"shared mapping of a file never opened for write", mapShared, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			start := lagNow()
			dir, path := clockWorkspace(t, "mapped.bin", start.Add(-500*time.Microsecond))
			var writes []FileWrite
			if c.opened {
				writes = []FileWrite{{Path: path}}
			}
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: lagCoarse(start),
				Processes: mmapProc(path, protRead|protWrite, c.flags, writes...)}
			if _, ok := rc.TraceOutputs()[path]; ok {
				t.Fatalf("the floor was widened for a mapping that cannot have written the file: %v", rc.TraceOutputs())
			}
		})
	}
}

// An mmap event whose file the tracer could not name carries no path and
// must not widen anything.
func TestUnnamedSharedMappingWidensNothing(t *testing.T) {
	start := lagNow()
	dir, path := clockWorkspace(t, "mapped.bin", start.Add(-500*time.Microsecond))
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: lagCoarse(start),
		Processes: mmapProc("", protRead|protWrite, mapShared, FileWrite{Path: path})}
	if _, ok := rc.TraceOutputs()[path]; ok {
		t.Fatalf("an unnamed mapping widened the floor: %v", rc.TraceOutputs())
	}
}

// A file written by copy_file_range, sendfile, splice or writev has no
// byte-counted record, only the open-for-write one, but the tracer saw the
// command ask the kernel for write permission on it. That is the same
// evidence as a counted write, for the same reason, and no more: a file the
// command never opened for write, and a permission on another path, widen
// nothing.
func TestPermittedWriteIsAProductInTheLagWindow(t *testing.T) {
	start := lagNow()
	dir, path := clockWorkspace(t, "copied.bin", start.Add(-500*time.Microsecond))
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: lagCoarse(start),
		Processes: []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/cp", FileOps: &FileActivity{Writes: []FileWrite{{Path: path}}}, permittedWrites: []string{path}}}}
	if _, ok := rc.TraceOutputs()[path]; !ok {
		t.Fatalf("a permitted write (mtime inside the lag window) was dropped: %v", rc.TraceOutputs())
	}
}

func TestPermittedWriteElsewhereWidensNothing(t *testing.T) {
	start := lagNow()
	dir, path := clockWorkspace(t, "opened.bin", start.Add(-500*time.Microsecond))
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: lagCoarse(start),
		Processes: []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/cc", FileOps: &FileActivity{Writes: []FileWrite{{Path: path}}}, permittedWrites: []string{filepath.Join(dir, "other.bin")}}}}
	if _, ok := rc.TraceOutputs()[path]; ok {
		t.Fatalf("a write permission on another path widened this one: %v", rc.TraceOutputs())
	}
}

// The file was last changed (ctime) before the trace: a write permission on
// its name changed nothing there.
func TestPermittedWriteBeforeTheCoarseStartIsNotAProduct(t *testing.T) {
	dir, path := clockWorkspace(t, "old.bin", time.Now().Add(-time.Hour))
	requireCtime(t, path)
	start := time.Now().Add(100 * time.Millisecond) // after the file's ctime
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: lagCoarse(start),
		Processes: []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/cp", FileOps: &FileActivity{Writes: []FileWrite{{Path: path}}}, permittedWrites: []string{path}}}}
	if _, ok := rc.TraceOutputs()[path]; ok {
		t.Fatalf("a file last written an hour before the trace became a product on a write permission: %v", rc.TraceOutputs())
	}
}
