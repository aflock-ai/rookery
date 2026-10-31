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
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A product is a file the trace saw written, not a file with a new mtime:
// utimensat sets mtime to anything. Both directions are held here, on both
// backends' kinds of evidence (ptrace names the written path, eBPF the written
// inode):
//
//   - proven: a written file whose mtime was put back before the trace is a
//     product, and is not named unproven.
//   - none: a file unchanged since before the trace (ctime, which the kernel
//     sets on every change and utimensat cannot set back, is before the
//     start) is not a product, whatever mtime was set on it.
//   - unproven: a file whose ctime and mtime are in the trace but that no
//     write of it accounts for (touch -d, chmod, or a writer the trace did
//     not see) may be a product only if it is named unproven.
func TestTraceOutputsJudgeAWriteByWhatTheTraceSawNotByMtime(t *testing.T) {
	past := time.Date(2021, 6, 7, 17, 47, 56, 0, time.UTC)
	for _, tc := range []struct {
		name string
		// fileBeforeStart creates the file before the trace began (its ctime
		// is then before the start), as an input or a planted file would be.
		fileBeforeStart bool
		mtime           time.Time
		future          bool   // mtime is start + 1h instead of mtime
		evidence        string // "write-bytes", "write-inode", "open-only", "read-only", "none"
		want            string // "proven", "none", "unproven"
	}{
		{"ptrace: bytes written to a pinned file, mtime put back (msbuild copy, cp -p, tar x)", false, past, false, "write-inode-ptrace", "proven"},
		{"bytes written by name only, no identity, mtime put back", false, past, false, "write-bytes", "none"},
		{"ebpf: written inode, mtime put back", false, past, false, "write-inode", "proven"},
		{"opened for write, nothing written, old mtime (a lock file)", false, past, false, "open-only", "none"},
		{"read only, mtime set ahead before the build", true, time.Time{}, true, "read-only", "none"},
		{"opened for write, nothing written, mtime set ahead before the build", true, time.Time{}, true, "open-only", "none"},
		{"no record, mtime set ahead before the build (survivor walk)", true, time.Time{}, true, "none", "none"},
		{"bytes written by name, but the file there is unchanged since before the build", true, past, false, "write-bytes", "none"},
		// Changed during the trace (ctime in it), but only its metadata: a
		// touch -d or chmod of an input. ctime is not a write.
		{"opened for write, nothing written, touched ahead during the build", false, time.Time{}, true, "open-only", "unproven"},
		{"no record at all, touched ahead during the build (survivor walk)", false, time.Time{}, true, "none", "unproven"},
		{"read only, touched ahead during the build", false, time.Time{}, true, "read-only", "unproven"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, "out.dll")
			var start time.Time
			if tc.fileBeforeStart {
				if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
					t.Fatal(err)
				}
				// The trace starts after the file's last change (its ctime).
				start = time.Now().Add(100 * time.Millisecond)
			} else {
				start = time.Now().Add(-time.Second)
				if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			mtime := tc.mtime
			if tc.future {
				mtime = start.Add(time.Hour)
			}
			if err := os.Chtimes(p, mtime, mtime); err != nil {
				t.Fatal(err)
			}
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build"}
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick)}
			switch tc.evidence {
			case "write-bytes":
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}
			case "write-inode-ptrace":
				// Proof needs the generation (a birth time alone is
				// birth-bound, TestBirthBoundProductIsNamed).
				if _, err := inodeGeneration(p); err != nil {
					t.Skip("no inode generation on this filesystem")
				}
				birth, _ := fileBirth(p)
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}
				proc.noteWritten(idOf(t, p), birth)
			case "write-inode":
				// eBPF reports the generation and no birth time: on a
				// filesystem without generations its match is no proof.
				if _, err := inodeGeneration(p); err != nil {
					t.Skip("no inode generation on this filesystem")
				}
				rc.writtenFilesSeen = true
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}
				proc.writtenInodes = map[fileID]struct{}{idOf(t, p): {}}
			case "open-only":
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p}}}
			case "read-only":
				proc.OpenedFiles = map[string]cryptoutil.DigestSet{p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: "x"}}
			}
			rc.Processes = []ProcessInfo{proc}
			_, product := rc.TraceOutputs()[p]
			named := slices.Contains(rc.productsUnproven, p)
			switch {
			case tc.want == "proven" && (!product || named):
				t.Fatalf("product = %v, named unproven = %v; want a proven product (mtime %v, start %v)", product, named, mtime, start)
			case tc.want == "none" && product:
				t.Fatalf("a file unchanged since before the trace is a product (mtime %v, start %v, evidence %s)", mtime, start, tc.evidence)
			case tc.want == "unproven" && product && !named:
				t.Fatalf("a product no write accounts for is not named unproven (evidence %s): %v", tc.evidence, rc.productsUnproven)
			}
		})
	}
}

// A product admitted on its times alone makes the coverage incomplete, with a
// gap carrying its count: a policy that requires complete coverage, or
// refuses that gap, then refuses a run whose products include a touched
// input. ptrace names it products-unproven; eBPF, whose hooks do not yet bind
// a write to a file incarnation on every filesystem, names it
// products-unverified and never products-unproven. (No backend reports
// complete coverage today: eBPF keeps the network-paths gap, #14821.)
func TestProductAdmittedOnTimesAloneMakesCoverageIncomplete(t *testing.T) {
	for _, tc := range []struct {
		backend   string
		gap, none string
	}{
		{TraceBackendPtrace, GapProductsUnproven, GapProductsUnverified},
		{TraceBackendEBPF, GapProductsUnverified, GapProductsUnproven},
	} {
		t.Run(tc.backend, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(-time.Second)
			touched := filepath.Join(dir, "vendored.so")
			if err := os.WriteFile(touched, []byte("an input the build never wrote"), 0o644); err != nil {
				t.Fatal(err)
			}
			ahead := start.Add(time.Hour) // touch -d, during the build: ctime moves into the trace
			if err := os.Chtimes(touched, ahead, ahead); err != nil {
				t.Fatal(err)
			}
			fan := fanotifyOutcome{State: fanotifyActive}
			rc := &CommandRun{
				traceeWorkdir:        dir,
				traceStartTime:       start,
				resolvedTraceBackend: tc.backend,
				fanotifyOutcome:      fan,
				Processes:            []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/touch", FileOps: &FileActivity{Writes: []FileWrite{{Path: touched}}}}},
			}
			rc.Summary = &TraceSummary{}
			rc.Summary.Diagnostics.EBPFSendHookAttached = true
			rc.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{Backend: tc.backend, Diagnostics: rc.Summary.Diagnostics, Fanotify: fan})
			if _, ok := gapKinds(rc.Summary.Coverage)[tc.gap]; ok {
				t.Fatalf("setup: a %s gap before any product was judged", tc.gap)
			}
			if _, ok := rc.TraceOutputs()[touched]; !ok {
				t.Skip("the touched input is not a product at all; nothing to flag")
			}
			rc.recordProductsUnproven(nil)
			c := rc.Summary.Coverage
			if c.Complete {
				t.Fatalf("a product admitted on its times alone left coverage complete: %+v", c.Gaps)
			}
			g, ok := gapKinds(c)[tc.gap]
			if !ok || g.Count != 1 {
				t.Fatalf("want a %s gap with count 1, got %+v (gaps %+v)", tc.gap, g, c.Gaps)
			}
			if _, ok := gapKinds(c)[tc.none]; ok {
				t.Fatalf("%s backend reported %s", tc.backend, tc.none)
			}
			d := rc.Summary.Diagnostics
			n, paths := d.ProductsUnproven, d.ProductsUnprovenPaths
			if tc.backend == TraceBackendEBPF {
				n, paths = d.ProductsUnverified, d.ProductsUnverifiedPaths
			}
			if n != 1 || len(paths) != 1 || paths[0] != touched {
				t.Fatalf("diagnostics do not name the product: %d %v", n, paths)
			}
		})
	}
}

// Evidence that only says a write may have happened is not a write the trace
// saw: a write permission the kernel granted (eBPF security_file_permission),
// a FAN_CLOSE_WRITE (fired by any close of a descriptor opened for writing,
// with or without a byte written), a writable shared mapping. Each one here
// sits on an input the build only touched (chmod or utimensat during the
// trace, so its ctime is in the trace and its mtime says what the build
// chose). None of them may make it a product the trace proved.
func TestWriteAttemptsAreNotWriteEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mtime func(start time.Time) time.Time
		setup func(t *testing.T, rc *CommandRun, proc *ProcessInfo, p string)
	}{
		{"a permitted write, mtime kept old", func(time.Time) time.Time { return time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC) },
			func(_ *testing.T, _ *CommandRun, proc *ProcessInfo, p string) {
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p}}}
				proc.permittedWrites = []string{p}
			}},
		{"a permitted write, mtime set ahead", func(s time.Time) time.Time { return s.Add(time.Hour) },
			func(_ *testing.T, _ *CommandRun, proc *ProcessInfo, p string) {
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p}}}
				proc.permittedWrites = []string{p}
			}},
		{"a writable shared mapping, mtime kept old", func(time.Time) time.Time { return time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC) },
			func(_ *testing.T, _ *CommandRun, proc *ProcessInfo, p string) {
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p}}}
				proc.SyscallEvents = []SyscallEvent{{Syscall: "mmap", Path: p, Args: []int{0, 1, mapSharedFlag}}}
			}},
		{"eBPF: a writable shared mapping that stored nothing, mtime set ahead", func(s time.Time) time.Time { return s.Add(time.Hour) },
			func(t *testing.T, rc *CommandRun, proc *ProcessInfo, p string) {
				rc.writtenFilesSeen = true
				pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
				f := idOf(t, p)
				ev := &ebpf.SecurityEvent{EventHeader: ebpf.EventHeader{PID: 1, TGID: 1}, SyscallNr: ebpfSecMmap, Dev: f.dev, Gen: f.gen}
				ev.Args[0], ev.Args[1], ev.Args[2], ev.Args[3] = 2, 1, 5, f.ino // PROT_WRITE, MAP_SHARED
				recordEBPFMappedWrite(pctx, ev)
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p}}}
				*proc = mergeInodes(*proc, pctx.processes[1])
			}},
		{"FAN_CLOSE_WRITE of a descriptor that wrote nothing, mtime set ahead", func(s time.Time) time.Time { return s.Add(time.Hour) },
			func(_ *testing.T, rc *CommandRun, proc *ProcessInfo, p string) {
				proc.FileOps = &FileActivity{Writes: []FileWrite{{Path: p}}}
				rc.fanotifyProductDigests = map[string][32]byte{p: {}}
			}},
		{"FAN_CLOSE_WRITE with no other record, mtime set ahead", func(s time.Time) time.Time { return s.Add(time.Hour) },
			func(_ *testing.T, rc *CommandRun, _ *ProcessInfo, p string) {
				rc.fanotifyProductDigests = map[string][32]byte{p: {}}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(-time.Second)
			p := filepath.Join(dir, "vendored.so")
			if err := os.WriteFile(p, []byte("an input"), 0o644); err != nil {
				t.Fatal(err)
			}
			m := tc.mtime(start)
			if err := os.Chtimes(p, m, m); err != nil { // during the trace: ctime moves into it
				t.Fatal(err)
			}
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build"}
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick)}
			tc.setup(t, rc, &proc, p)
			rc.Processes = []ProcessInfo{proc}
			if _, ok := rc.TraceOutputs()[p]; ok && !slices.Contains(rc.productsUnproven, p) {
				t.Fatalf("a write attempt made %s a proven product", p)
			}
		})
	}
}

// mergeInodes gives proc the file records rec holds, whatever fields hold them.
func mergeInodes(proc ProcessInfo, rec *ProcessInfo) ProcessInfo {
	fo := proc.FileOps
	proc = *rec
	proc.FileOps = fo
	return proc
}

// An inode number is reused once its file is unlinked, and where the
// filesystem keeps no generation dev and ino are all the identity there is.
// The birth time ptrace read through its pin admits the file as written (an
// old mtime does not drop it) but proves nothing: the coarse clock repeats
// within a tick. A file whose birth time is another is not the one written.
func TestReusedInodeNumberIsNotTheWrittenFile(t *testing.T) {
	stubNoGeneration(t)
	for _, tc := range []struct {
		name      string
		sameBirth bool
	}{
		{"the written file itself", true},
		{"another file reusing the number", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(-time.Second)
			p := filepath.Join(dir, "out.so")
			if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
				t.Fatal(err)
			}
			birth, ok := fileBirth(p)
			if !ok {
				t.Skip("no birth time on this filesystem")
			}
			old := time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC)
			if err := os.Chtimes(p, old, old); err != nil {
				t.Fatal(err)
			}
			if !tc.sameBirth {
				birth = birth.Add(-time.Minute) // the earlier holder of the number
			}
			id := idOf(t, p)
			id.gen = 0
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
				FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}}
			proc.noteWritten(id, birth)
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick), Processes: []ProcessInfo{proc}}
			_, product := rc.TraceOutputs()[p]
			if product != tc.sameBirth {
				t.Fatalf("product = %v, want %v", product, tc.sameBirth)
			}
			if product && !slices.Contains(rc.productsUnproven, p) {
				t.Fatalf("a file bound by birth time alone is not named unproven")
			}
		})
	}
}

// stubNoGeneration makes the filesystem look like one that keeps no inode
// generation (overlayfs, tmpfs) for the rest of the test.
func stubNoGeneration(t *testing.T) {
	t.Helper()
	prev := readFileGeneration
	readFileGeneration = func(f *os.File) (generation, error) {
		g, err := prev(f)
		if err != nil && !errors.Is(err, errNoGeneration) {
			return g, err
		}
		g.id.gen, g.source = 0, genSourceNone
		return g, errNoGeneration
	}
	t.Cleanup(func() { readFileGeneration = prev })
}

// Where the filesystem keeps no generation and the tracer read no birth time
// (eBPF reports neither on overlayfs or tmpfs), dev and ino name a slot, not a
// file: once the written file is unlinked the number is handed to the next
// file made, by anyone. A match there is no proof the file at the path is the
// one written.
func TestInodeNumberWithoutIncarnationIsNotProof(t *testing.T) {
	prev := readFileGeneration
	readFileGeneration = func(f *os.File) (generation, error) {
		g, err := prev(f)
		if err != nil && !errors.Is(err, errNoGeneration) {
			return g, err
		}
		g.id.gen, g.source = 0, genSourceNone
		return g, errNoGeneration
	}
	t.Cleanup(func() { readFileGeneration = prev })

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Second)
	p := filepath.Join(dir, "out.so")
	if err := os.WriteFile(p, []byte("made by a process outside the trace"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	id := idOf(t, p)
	id.gen = 0
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
		FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}, writtenInodes: map[fileID]struct{}{id: {}}}
	rc := &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick), Processes: []ProcessInfo{proc}}
	if _, ok := rc.TraceOutputs()[p]; ok && !slices.Contains(rc.productsUnproven, p) {
		t.Fatalf("an inode number with no generation or birth time proved %s written", p)
	}
}

// A file the trace saw written, on a filesystem without generations, is a
// product whatever its mtime, named unproven, and counted under the
// birth-bound gap: dev, ino and a coarse-clock birth time cannot tell it from
// a file made in its inode number after it was freed.
func TestBirthBoundProductIsNamed(t *testing.T) {
	stubNoGeneration(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Second)
	p := filepath.Join(dir, "out.dll")
	if err := os.WriteFile(p, []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	birth, ok := fileBirth(p)
	if !ok {
		t.Skip("no birth time on this filesystem")
	}
	old := time.Date(2021, 6, 7, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	id := idOf(t, p)
	id.gen = 0
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build", FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}}
	proc.noteWritten(id, birth)
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start, resolvedTraceBackend: TraceBackendPtrace, Processes: []ProcessInfo{proc}}
	rc.Summary = &TraceSummary{}
	rc.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace})
	if _, ok := rc.TraceOutputs()[p]; !ok {
		t.Fatalf("a written file with an old mtime on a filesystem without generations is not a product")
	}
	if !slices.Contains(rc.productsUnproven, p) {
		t.Fatalf("a file bound by birth time alone is not named unproven")
	}
	rc.recordProductsUnproven(nil)
	gaps := gapKinds(rc.Summary.Coverage)
	if g, ok := gaps[GapProductsBirthBound]; !ok || g.Count != 1 {
		t.Fatalf("want a %s gap with count 1: %+v", GapProductsBirthBound, rc.Summary.Coverage.Gaps)
	}
	if g, ok := gaps[GapProductsUnproven]; !ok || g.Count != 1 {
		t.Fatalf("want a %s gap with count 1: %+v", GapProductsUnproven, rc.Summary.Coverage.Gaps)
	}
}
