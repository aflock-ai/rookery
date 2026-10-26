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
)

// A build writes a temporary and renames it into place (Go, Cargo, gcc -o, an
// editor's save). The write is recorded against the temporary's name, so the
// destination has a rename record and nothing else, and under the coarse-clock
// lag of #15639 its mtime can fall a tick before the trace start. A rename
// moves the inode and leaves its mtime alone, so what decides is the file: was
// the inode now at this path written? The records name paths, not files, and
// reading a write off a sequence of names breaks on every reuse of a name, so
// no test here depends on the order or shape of the renames.

func renameFixture(t *testing.T, mtime time.Time, names ...string) (dir string, paths []string) {
	t.Helper()
	dir, first := clockWorkspace(t, names[0], mtime)
	paths = append(paths, first)
	for _, n := range names[1:] {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return dir, paths
}

func idOf(t *testing.T, path string) fileID {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := fileIDOf(info)
	if !ok {
		t.Fatalf("no file identity for %s", path)
	}
	// The tracer reports the generation with every open; userspace can read
	// it back only where the filesystem answers FS_IOC_GETVERSION.
	if got, err := inodeGeneration(path); err == nil {
		id.gen = got.gen
	}
	return id
}

func inodeProc(writes []FileWrite, written []fileID, renames ...FileRename) []ProcessInfo {
	set := make(map[fileID]struct{}, len(written))
	for _, id := range written {
		set[id] = struct{}{}
	}
	return []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/cc", FileOps: &FileActivity{Writes: writes, Renames: renames}, writtenInodes: set}}
}

// lagRun is an eBPF run whose written-file hook attached: written files
// decide, and names alone count for nothing.
func lagRun(dir string, start time.Time, procs []ProcessInfo) *CommandRun {
	return &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick), Processes: procs}
}

func TestRenameDestinationOfAWrittenInodeIsAProductInTheLagWindow(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "out.bin", "out.bin.tmp")
	dest, tmp := p[0], p[1]
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: tmp, Bytes: countedWrite}}, []fileID{idOf(t, dest)}, FileRename{OldPath: tmp, NewPath: dest}))
	if _, ok := rc.TraceOutputs()[dest]; !ok {
		t.Fatalf("the destination holding a written inode (mtime inside the lag window) was dropped: %v", rc.TraceOutputs())
	}
}

// A source that was only opened for write recorded no bytes, so no inode: the
// destination is a file the command moved (the lock-file case).
func TestRenameDestinationOfAnOpenOnlySourceStaysStrict(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "out.bin", "out.bin.tmp")
	dest, tmp := p[0], p[1]
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: tmp}}, nil, FileRename{OldPath: tmp, NewPath: dest}))
	if _, ok := rc.TraceOutputs()[dest]; ok {
		t.Fatalf("a rename of a file the command only opened widened the floor: %v", rc.TraceOutputs())
	}
}

// mv of a file nobody wrote: a pre-existing file moved into place.
func TestRenameOfAFileThatWasNeverWrittenStaysStrict(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "moved.bin", "orig.bin")
	dest, src := p[0], p[1]
	rc := lagRun(dir, start, inodeProc(nil, nil, FileRename{OldPath: src, NewPath: dest}))
	if _, ok := rc.TraceOutputs()[dest]; ok {
		t.Fatalf("a moved file with no write record became a product: %v", rc.TraceOutputs())
	}
}

// The sequences that fooled the path-keyed carry (#15680 review rounds 1 to 3):
// the destination holds a file the command never wrote while a written file
// shares or reuses its source's name. Every one has a counted write by name on
// the source and a rename record, and none may make the destination a product,
// because the inode at the destination is not a written one.
func TestRenameDestinationHoldingAnUnwrittenFileStaysStrictWhateverTheNames(t *testing.T) {
	start := time.Now()
	inWindow := start.Add(-500 * time.Microsecond)
	for _, c := range []struct {
		name    string
		renames func(dir, a, b string) []FileRename
	}{
		{"the source name was reused (mv a b; write a)", func(dir, a, b string) []FileRename {
			return []FileRename{{OldPath: a, NewPath: b}}
		}},
		{"the same pair is renamed twice", func(dir, a, b string) []FileRename {
			return []FileRename{{OldPath: a, NewPath: b}, {OldPath: a, NewPath: b}}
		}},
		{"a directory above the source was renamed afterwards", func(dir, a, b string) []FileRename {
			return []FileRename{{OldPath: a, NewPath: b}, {OldPath: dir, NewPath: dir + ".moved"}}
		}},
		{"the destination was fed by two sources", func(dir, a, b string) []FileRename {
			return []FileRename{{OldPath: a, NewPath: b}, {OldPath: filepath.Join(dir, "y.bin"), NewPath: b}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, p := renameFixture(t, inWindow, "b.bin", "a.bin")
			b, a := p[0], p[1]
			// a is the file the command wrote (a new one at the reused name);
			// b is the pre-existing file the first rename moved there.
			rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: a, Bytes: countedWrite}}, []fileID{idOf(t, a)}, c.renames(dir, a, b)...))
			if _, ok := rc.TraceOutputs()[b]; ok {
				t.Fatalf("a destination holding a file nobody wrote was admitted: %v", rc.TraceOutputs())
			}
		})
	}
}

// a -> b -> c with the write behind a, whatever the order the processes'
// records arrive in and however many hops: only c's inode matters.
func TestRenameChainEndsAtTheWrittenInode(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "c.bin", "a.bin", "b.bin")
	c, a, b := p[0], p[1], p[2]
	hop1 := ProcessInfo{ProcessID: 1, FileOps: &FileActivity{Writes: []FileWrite{{Path: a, Bytes: countedWrite}}, Renames: []FileRename{{OldPath: a, NewPath: b}}}, writtenInodes: map[fileID]struct{}{idOf(t, c): {}}}
	hop2 := ProcessInfo{ProcessID: 2, FileOps: &FileActivity{Renames: []FileRename{{OldPath: b, NewPath: c}}}}
	for name, procs := range map[string][]ProcessInfo{"later hop first": {hop2, hop1}, "earlier hop first": {hop1, hop2}} {
		t.Run(name, func(t *testing.T) {
			if _, ok := lagRun(dir, start, procs).TraceOutputs()[c]; !ok {
				t.Fatalf("the end of a rename chain holding a written inode was dropped: %v", lagRun(dir, start, procs).TraceOutputs())
			}
		})
	}
}

// A swap (a -> b, b -> a) has no loop to terminate: only the file written is a
// product, and it is whichever name it ended up under.
func TestRenameSwapAdmitsOnlyTheWrittenFile(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "a.bin", "b.bin")
	a, b := p[0], p[1]
	// The bytes were written under a temporary name that is gone by exit.
	gone := filepath.Join(dir, "gone.bin")
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: gone, Bytes: countedWrite}}, []fileID{idOf(t, b)},
		FileRename{OldPath: a, NewPath: b}, FileRename{OldPath: b, NewPath: a}))
	out := rc.TraceOutputs()
	if _, ok := out[b]; !ok {
		t.Errorf("the written file, now at b, was dropped: %v", out)
	}
	if _, ok := out[a]; ok {
		t.Errorf("the file swapped into a was never written but became a product: %v", out)
	}
}

// Same inode number on another device is another file.
func TestWrittenInodeOnAnotherDeviceDoesNotMatch(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "out.bin", "out.bin.tmp")
	dest, tmp := p[0], p[1]
	id := idOf(t, dest)
	id.dev++
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: tmp, Bytes: countedWrite}}, []fileID{id}, FileRename{OldPath: tmp, NewPath: dest}))
	if _, ok := rc.TraceOutputs()[dest]; ok {
		t.Fatalf("an inode number from another device matched: %v", rc.TraceOutputs())
	}
}

// Identity decides among paths the trace already names. A file in the
// workspace that holds a written inode (a foreign file reusing a deleted
// written inode number, say) but that no record names as a write, rename or
// link destination is not found by scanning for the inode.
func TestWrittenInodeNeverAdmitsAPathTheTraceDoesNotName(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "named.bin", "foreign.bin")
	named, foreign := p[0], p[1]
	// named was only opened for write (no bytes), so it has no evidence by name.
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: named}}, []fileID{idOf(t, foreign)}))
	out := rc.TraceOutputs()
	if _, ok := out[foreign]; ok {
		t.Fatalf("a path no record names was admitted by its inode: %v", out)
	}
	if _, ok := out[named]; ok {
		t.Fatalf("the named path's own inode was not the written one, but it was admitted: %v", out)
	}
}

// A name holding a counted write is not evidence for whatever file holds the
// name at exit. write a; mv a b; ln untouched a: the write by name is on a, the
// written file is b, and a now holds a file the command never wrote. Where the
// tracer reports written files, the file decides.
func TestCountedNameHoldingAnotherFileStaysStrict(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "a.bin", "b.bin")
	a, b := p[0], p[1]
	procs := inodeProc([]FileWrite{{Path: a, Bytes: countedWrite}}, []fileID{idOf(t, b)}, FileRename{OldPath: a, NewPath: b})
	out := lagRun(dir, start, procs).TraceOutputs()
	if _, ok := out[a]; ok {
		t.Errorf("a name whose written file moved away vouched for the untouched file now there: %v", out)
	}
	if _, ok := out[b]; !ok {
		t.Errorf("the written file, renamed to b, was dropped: %v", out)
	}
}

// Without the written-file hook (ptrace, a kernel fexit/vfs_write does not
// attach on) a counted write's name is the only evidence, and it counts.
func TestCountedNameCountsWithoutTheWrittenFileHook(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "a.bin")
	a := p[0]
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: a, Bytes: countedWrite}}, nil))
	rc.writtenFilesSeen = false
	if _, ok := rc.TraceOutputs()[a]; !ok {
		t.Fatalf("a name with a counted write lost its evidence without the hook")
	}
}

// An inode number freed by an unlink can be handed to the next file created;
// the generation is what changes. Where the filesystem reports one, a written
// inode number under another generation is another file.
func TestWrittenInodeOfAnotherGenerationDoesNotMatch(t *testing.T) {
	start := time.Now()
	dir, p := renameFixture(t, start.Add(-500*time.Microsecond), "out.bin", "out.bin.tmp")
	dest, tmp := p[0], p[1]
	if _, err := inodeGeneration(dest); err != nil {
		t.Skip("filesystem reports no inode generation")
	}
	id := idOf(t, dest)
	id.gen++
	rc := lagRun(dir, start, inodeProc([]FileWrite{{Path: tmp, Bytes: countedWrite}}, []fileID{id}, FileRename{OldPath: tmp, NewPath: dest}))
	if _, ok := rc.TraceOutputs()[dest]; ok {
		t.Fatalf("a reused inode number (other generation) matched: %v", rc.TraceOutputs())
	}
}
