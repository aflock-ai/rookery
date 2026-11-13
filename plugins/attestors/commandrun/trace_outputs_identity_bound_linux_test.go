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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// identityWorkspace is a workspace on a filesystem that reports inode
// generations, and a start a second before now: every file the test writes
// has its mtime and ctime in the trace.
func identityWorkspace(t *testing.T) (dir string, start time.Time) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, ".probe")
	if err := os.WriteFile(probe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(probe) }()
	if _, err := inodeGeneration(probe); errors.Is(err, errNoGeneration) {
		t.Skipf("%s keeps no inode generation; identity cannot prove anything here", dir)
	}
	return dir, time.Now().Add(-time.Second)
}

func writeProduct(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hexSum(content string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(content))) }

// A build writes out/d1/f and renames the directory d1 to d2 (tracecheck
// products P19). The write is recorded under out/d1/f, gone at export; the
// file now at out/d2/f is the inode the kernel wrote, so it is the build's
// product and proven, found by the survivor walk at a name no event used. On
// ext4 it was named unverified, because the walk never asked the file who it is.
func TestTraceOutputs_DirRenamedProductBoundByIdentity(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		t.Run(fmt.Sprintf("writtenInode=%v", recorded), func(t *testing.T) {
			dir, start := identityWorkspace(t)
			const content = "linked by the build"
			old := filepath.Join(dir, "out", "d1", "f")
			writeProduct(t, old, content)
			id := idOf(t, old)
			if err := os.Rename(filepath.Join(dir, "out", "d1"), filepath.Join(dir, "out", "d2")); err != nil {
				t.Fatal(err)
			}
			now := filepath.Join(dir, "out", "d2", "f")
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
				FileOps: &FileActivity{Writes: []FileWrite{{Path: old, Bytes: len(content)}}}}
			if recorded {
				proc.writtenInodes = map[fileID]struct{}{id: {}}
			}
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc}}

			out := rc.TraceOutputs()
			got, ok := out[now]
			if !ok {
				t.Fatalf("the renamed product is not a product: %v", out)
			}
			if !recorded {
				if got.Source != "trace-mtime-survivor" || !slices.Contains(rc.productsUnproven, now) {
					t.Fatalf("a file no write the trace saw explains is proven: %+v, unproven %v", got, rc.productsUnproven)
				}
				if r := rc.productsUnprovenReason[now]; r != unprovenSurvivorOnly {
					t.Fatalf("reason = %q, want %q", r, unprovenSurvivorOnly)
				}
				return
			}
			if got.Source != "trace-write-identity" {
				t.Fatalf("source = %q, want trace-write-identity", got.Source)
			}
			if slices.Contains(rc.productsUnproven, now) {
				t.Fatalf("the written inode, renamed with its directory, is named unproven: %v (%v)", rc.productsUnproven, rc.productsUnprovenReason)
			}
			if got.Digest["sha256"] != hexSum(content) {
				t.Fatalf("digest = %v, want the file's sha256 %s", got.Digest, hexSum(content))
			}
			if !slices.Contains(rc.productsIdentityBound, now) {
				t.Fatalf("a product proven by identity alone is not counted unguarded: %v", rc.productsIdentityBound)
			}
		})
	}
}

// FAN_CLOSE_WRITE fires on the last close of any descriptor opened for
// writing, so a path outside the workspace that only fanotify reports (an
// outsider closed it for write, or a touch moved no bytes) proves nothing until
// the file there is one the kernel saw the build write.
func TestTraceOutputs_FanotifyOnlyProductBoundByIdentity(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		t.Run(fmt.Sprintf("writtenInode=%v", recorded), func(t *testing.T) {
			dir, start := identityWorkspace(t)
			elsewhere, _ := identityWorkspace(t)
			const content = "closed for write"
			p := filepath.Join(elsewhere, "artifact.tar")
			writeProduct(t, p, content)
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build"}
			if recorded {
				proc.writtenInodes = map[fileID]struct{}{idOf(t, p): {}}
			}
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc},
				fanotifyProductDigests: map[string][32]byte{p: sha256.Sum256([]byte(content))}}

			out := rc.TraceOutputs()
			if out[p].Source != "fanotify-close-write" || out[p].Digest["sha256"] != hexSum(content) {
				t.Fatalf("the close-write digest is not the product's: %+v", out[p])
			}
			named := slices.Contains(rc.productsUnproven, p)
			if named == recorded {
				t.Fatalf("unproven = %v with writtenInode = %v (%v)", named, recorded, rc.productsUnprovenReason)
			}
			if !recorded && rc.productsUnprovenReason[p] != unprovenNotWritten {
				t.Fatalf("reason = %q, want %q", rc.productsUnprovenReason[p], unprovenNotWritten)
			}
		})
	}
}

// Every unproven product carries one reason, so the census can tell "the
// kernel reported no write" from "it reported one the file at the path does
// not match", and the counts add up to the unproven count. The product proven
// by identity is counted apart, as unguarded against an outside writer.
func TestProductsUnverifiedByReason(t *testing.T) {
	dir, start := identityWorkspace(t)
	elsewhere, _ := identityWorkspace(t)

	proven := filepath.Join(dir, "out", "proven")
	writeProduct(t, proven, "proven")
	survivor := filepath.Join(dir, "out", "survivor")
	writeProduct(t, survivor, "no record")
	reused := filepath.Join(elsewhere, "reused")
	writeProduct(t, reused, "another incarnation")
	fanOnly := filepath.Join(elsewhere, "fan-only")
	writeProduct(t, fanOnly, "closed for write")
	fanGone := filepath.Join(elsewhere, "fan-gone")

	other := idOf(t, reused)
	other.gen++ // the number, an earlier incarnation of it
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
		FileOps:       &FileActivity{Writes: []FileWrite{{Path: proven, Bytes: len("proven")}}},
		writtenInodes: map[fileID]struct{}{idOf(t, proven): {}, other: {}}}
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
		resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc},
		fanotifyProductDigests: map[string][32]byte{
			reused:  sha256.Sum256([]byte("another incarnation")),
			fanOnly: sha256.Sum256([]byte("closed for write")),
			fanGone: sha256.Sum256([]byte("unlinked since")),
		}}
	rc.Summary = &TraceSummary{}
	rc.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF})
	rc.TraceOutputs()
	rc.recordProductsUnproven(nil)

	want := map[string]uint64{
		unprovenSurvivorOnly:       1,
		unprovenGenerationMismatch: 1,
		unprovenNotWritten:         1,
	}
	// fanGone was unlinked before export: it is no product, so it is no
	// "not-opened" unproven one either (dropDeleted), and it is counted.
	if !slices.Equal(rc.productsDeleted, []string{fanGone}) {
		t.Fatalf("dropped %v, want [%s]", rc.productsDeleted, fanGone)
	}
	d := rc.Summary.Diagnostics
	if fmt.Sprint(d.ProductsUnverifiedBy) != fmt.Sprint(want) {
		t.Fatalf("productsUnverifiedBy = %v, want %v (paths %v)", d.ProductsUnverifiedBy, want, d.ProductsUnverifiedPaths)
	}
	var sum uint64
	for _, n := range d.ProductsUnverifiedBy {
		sum += n
	}
	if sum != d.ProductsUnverified {
		t.Fatalf("reasons add to %d, unverified %d", sum, d.ProductsUnverified)
	}
	if slices.Contains(d.ProductsUnverifiedPaths, proven) {
		t.Fatalf("the proven product is named: %v", d.ProductsUnverifiedPaths)
	}
	if d.ProductsUnprovenBy != nil {
		t.Fatalf("the eBPF backend filled the ptrace reasons: %v", d.ProductsUnprovenBy)
	}
	if d.ProductsIdentityOnly != 1 {
		t.Fatalf("productsIdentityOnly = %d, want 1 (the proven product)", d.ProductsIdentityOnly)
	}
	if g, ok := gapKinds(rc.Summary.Coverage)[GapProductsOutsiderUnguarded]; !ok || g.Count != 1 {
		t.Fatalf("want a %s gap with count 1: %+v", GapProductsOutsiderUnguarded, rc.Summary.Coverage.Gaps)
	}

	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]json.RawMessage
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"productsUnverifiedBy", "productsIdentityOnly"} {
		if _, ok := back[k]; !ok {
			t.Fatalf("%s missing from %s", k, raw)
		}
	}
	var round TraceDiagnostics
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(round.ProductsUnverifiedBy) != fmt.Sprint(want) || round.ProductsIdentityOnly != 1 {
		t.Fatalf("round trip: %v %d", round.ProductsUnverifiedBy, round.ProductsIdentityOnly)
	}
}

// tmpfs keeps an i_generation but answers FS_IOC_GETVERSION with ENOTTY; the
// generation comes from its file handle instead, so a file the kernel wrote
// there is proven, not named for want of a generation.
func TestProductsUnverifiedByReason_TmpfsHandleGeneration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting tmpfs needs root")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=1m"); err != nil {
		t.Skipf("mount tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	start := time.Now().Add(-time.Second)
	p := filepath.Join(dir, "out.bin")
	writeProduct(t, p, "on tmpfs")
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := fileIDOf(info)
	if !ok {
		t.Fatal("no identity")
	}
	id.gen = shmemGeneration(t, p)
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build", writtenInodes: map[fileID]struct{}{id: {}},
		FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: len("on tmpfs")}}}}
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
		resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc}}
	rc.Summary = &TraceSummary{}
	if _, ok := rc.TraceOutputs()[p]; !ok {
		t.Fatal("the written file is not a product")
	}
	rc.recordProductsUnproven(nil)
	d := rc.Summary.Diagnostics
	if d.ProductsUnverified != 0 || d.ProductsGenerationSource[genSourceHandle] != 1 {
		t.Fatalf("productsUnverifiedBy = %v, productsGenerationSource = %v: want proven by its handle", d.ProductsUnverifiedBy, d.ProductsGenerationSource)
	}
}

// writtenFilesRecorded counts every wrote event userspace kept, repeats
// included, so a census can tell a product with no event from one whose
// event matched nothing at export.
func TestProductsWrittenFilesRecorded(t *testing.T) {
	pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	hdr := ebpf.EventHeader{PID: 7, TGID: 7}
	wrote := func(ino, ret uint64) {
		ev := &ebpf.SecurityEvent{EventHeader: hdr, SyscallNr: ebpf.SecWrote, Dev: 9, Gen: 3}
		ev.Args[0], ev.Args[1], ev.Args[2], ev.Args[3] = ret, ebpf.WroteWrite, ^uint64(0), ino
		recordEBPFWrote(pctx, ev)
	}
	wrote(11, 4096)
	wrote(11, 10)  // the same file again: counted, not deduplicated
	wrote(12, 0)   // moved nothing: refused
	wrote(0, 4096) // no inode: refused
	if pctx.writtenFilesRecorded != 2 {
		t.Fatalf("writtenFilesRecorded = %d, want 2", pctx.writtenFilesRecorded)
	}
}
