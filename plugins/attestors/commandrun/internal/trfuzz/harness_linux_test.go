// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package trfuzz

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The namespace, mount and chroot ops re-exec this binary as their child.
func TestMain(m *testing.M) {
	if ChildMain() {
		return
	}
	os.Exit(m.Run())
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Run must record the exact bytes it moved, so the oracle's reference is
// trustworthy. A write then an ordinary read of known content produce a truth
// whose hashes equal the content.
func TestRunRecordsHashesOfBytesMoved(t *testing.T) {
	ws := t.TempDir()
	content := []byte("dependency-bytes")
	ops := []Op{
		{Kind: OpWrite, Path: "dep.so", Content: content},
		{Kind: OpRead, Path: "dep.so", Content: content},
	}
	tr, eff, err := Run(ws, ops)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Writes) == 0 {
		t.Fatal("no writes recorded")
	}
	for _, w := range tr.Writes {
		if w.SHA256 != sha(content) || w.Path != filepath.Join(ws, "dep.so") {
			t.Errorf("write %+v, want %s/dep.so with %s", w, ws, sha(content))
		}
	}
	if len(tr.Reads) != 1 || tr.Reads[0].SHA256 != sha(content) {
		t.Errorf("reads = %+v, want one with %s", tr.Reads, sha(content))
	}
	if len(eff) != 2 {
		t.Errorf("effective ops = %d, want 2", len(eff))
	}
}

// Codex #17538 r1: a relative workspace used to be joined twice (work/work/f),
// every op failed silently and the empty truth read as a clean run.
func TestRunRelativeWorkspace(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	tr, _, err := Run("work", []Op{{Kind: OpRead, Path: "f", Content: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Reads) != 1 || tr.Reads[0].Path != filepath.Join(dir, "work", "f") {
		t.Fatalf("reads %+v, want one of %s/work/f", tr.Reads, dir)
	}
}

// An op that fails for a reason other than an environment refusal ends the
// run with an error rather than leaving a hole in the truth.
func TestRunPropagatesRealFailures(t *testing.T) {
	ws := t.TempDir()
	if err := os.Mkdir(filepath.Join(ws, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Writing a file over an existing directory is EISDIR: a harness failure.
	if _, _, err := Run(ws, []Op{{Kind: OpWrite, Path: "d", Content: []byte("x")}}); err == nil {
		t.Fatal("want an error for a write onto a directory")
	}
}

// open_by_handle_at needs CAP_DAC_READ_SEARCH. Without it the op must come
// back Skipped with no truth, never as a read the tracer is blamed for.
func TestRunRefusedOpIsSkippedWithNoTruth(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root holds CAP_DAC_READ_SEARCH; the refusal path is not reachable")
	}
	ws := t.TempDir()
	tr, eff, err := Run(ws, []Op{{Kind: OpOpenByHandle, Path: "h", Content: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	if eff[0].Skipped == "" || !strings.Contains(eff[0].Skipped, "refused") {
		t.Fatalf("effective op %+v, want Skipped", eff[0])
	}
	if len(tr.Reads) != 0 {
		t.Fatalf("reads %+v, want none for a refused op", tr.Reads)
	}
}

// Every read mechanism returns the bytes on disk.
func TestRunReadMechanisms(t *testing.T) {
	ws := t.TempDir()
	c := []byte("mechanism-bytes")
	for _, k := range []OpKind{OpOpen, OpOpenat2, OpPread, OpMmapRead, OpMmapExec} {
		tr, eff, err := Run(ws, []Op{{Kind: k, Path: string(k), Content: c}})
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if eff[0].Skipped != "" {
			t.Logf("%s skipped here: %s", k, eff[0].Skipped)
			continue
		}
		if len(tr.Reads) != 1 || tr.Reads[0].SHA256 != sha(c) {
			t.Errorf("%s reads %+v, want one with %s", k, tr.Reads, sha(c))
		}
	}
}

// A namespace fork reads in a real child process; when the kernel refuses the
// namespaces the op is Skipped, never faked in-process.
func TestRunForkNSReadsInAChild(t *testing.T) {
	ws := t.TempDir()
	c := []byte("child-bytes")
	tr, eff, err := Run(ws, []Op{{Kind: OpForkNS, Path: "n", Content: c}})
	if err != nil {
		t.Fatal(err)
	}
	if eff[0].Skipped != "" {
		t.Skipf("namespaces refused here: %s", eff[0].Skipped)
	}
	if len(tr.Reads) != 1 || tr.Reads[0].SHA256 != sha(c) {
		t.Fatalf("reads %+v, want the child's read of %s", tr.Reads, sha(c))
	}
}

// An io_uring op runs through an ordinary syscall today and must say so.
func TestRunDowngradesIOUringWhenUnavailable(t *testing.T) {
	ws := t.TempDir()
	ops := []Op{{Kind: OpIOUringRead, Path: "r.dat", Content: []byte("abc"), Via: ViaIOUring}}
	tr, eff, err := Run(ws, ops)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Reads) != 1 {
		t.Fatalf("reads = %+v, want one", tr.Reads)
	}
	if eff[0].Via != ViaSyscall || eff[0].Fallback == "" {
		t.Errorf("effective op %+v, want ViaSyscall and a Fallback after the io_uring fallback", eff[0])
	}
}

// A generated program runs end to end without error and records some truth,
// so the harness covers every op kind the generator can emit on an ordinary
// (unprivileged) host, with privileged ops falling back rather than failing.
func TestRunGeneratedProgram(t *testing.T) {
	ws := t.TempDir()
	prog := mustGenerate(t, 12345, GenConfig{MaxOps: 30})
	tr, eff, err := Run(ws, prog.Flatten())
	if err != nil {
		t.Fatal(err)
	}
	if len(eff) != len(prog.Ops) {
		t.Errorf("effective ops = %d, want %d", len(eff), len(prog.Ops))
	}
	if len(tr.Reads)+len(tr.Writes)+len(tr.Execs) == 0 {
		t.Error("generated program recorded no truth at all")
	}
}

// A rename moves no bytes, so truth must hold no read of the source (a read
// the tracer could never see would be a false material-missing on every
// rename) and exactly the destination as written. A copy_file_range does read
// the source in the kernel, so it records that read.
func TestRunCopySemantics(t *testing.T) {
	ws := t.TempDir()
	c := []byte("moved-bytes")
	tr, _, err := Run(ws, []Op{{Kind: OpRename, Src: "a", Dst: "b", Content: c}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Reads) != 0 {
		t.Errorf("rename recorded reads %+v, want none", tr.Reads)
	}
	if len(tr.Writes) != 1 || tr.Writes[0].Path != ws+"/b" || tr.Writes[0].SHA256 != sha(c) {
		t.Errorf("rename writes %+v, want only %s/b", tr.Writes, ws)
	}

	tr, _, err = Run(ws, []Op{{Kind: OpCopyFileRange, Src: "s", Dst: "d", Content: c}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Reads) != 1 || tr.Reads[0].Path != ws+"/s" || tr.Reads[0].SHA256 != sha(c) {
		t.Errorf("copy_file_range reads %+v, want one of %s/s", tr.Reads, ws)
	}
}

// Codex #17538 r2: a kernel copy the kernel refuses (FICLONE off btrfs/xfs)
// runs as read(2)/write(2) and must say so, or Exercised counts it.
func TestRunKernelCopyFallbackIsReported(t *testing.T) {
	ws := t.TempDir()
	_, eff, err := Run(ws, []Op{{Kind: OpReflink, Src: "s", Dst: "d", Content: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	if eff[0].Fallback == "" {
		t.Skip("this filesystem supports FICLONE; the fallback path is not reachable")
	}
	if Exercised(eff)[OpReflink] != 0 {
		t.Fatalf("Exercised counted a refused reflink: %+v", eff[0])
	}
}

// Codex #17538 r2: generated paths collide. An exec at a path an earlier op
// left 0644 must still run the script, not fail the program on EACCES.
func TestRunExecAfterNonExecutableFileAtSamePath(t *testing.T) {
	ws := t.TempDir()
	script := []byte("#!/bin/sh\nexit 0\n")
	tr, _, err := Run(ws, []Op{
		{Kind: OpMmapExec, Path: "x_a0", Content: []byte("data")},
		{Kind: OpExecScript, Path: "x_a0", Content: script},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Execs) != 1 || tr.Execs[0].SHA256 != sha(script) {
		t.Fatalf("execs %+v, want the script's exec", tr.Execs)
	}
}

// Bind, overlay and chroot reads run in a child with its own mount namespace
// (or root). Each either reads the bytes the program put there or comes back
// Skipped when the kernel refuses the namespace or mount; it never fakes a
// read in-process.
func TestRunMountAndChrootOpsReadInAChild(t *testing.T) {
	for _, k := range []OpKind{OpBindMount, OpOverlay, OpChroot} {
		t.Run(string(k), func(t *testing.T) {
			ws := t.TempDir()
			c := []byte("layer-bytes-" + string(k))
			tr, eff, err := Run(ws, []Op{{Kind: k, Path: "m", Content: c}})
			if err != nil {
				t.Fatal(err)
			}
			if eff[0].Skipped != "" {
				t.Skipf("refused here: %s", eff[0].Skipped)
			}
			if len(tr.Reads) != 1 || tr.Reads[0].SHA256 != sha(c) {
				t.Fatalf("reads %+v, want one with %s", tr.Reads, sha(c))
			}
			if len(tr.Reads[0].Aliases) == 0 {
				t.Errorf("read %+v carries no alias for the file's other name", tr.Reads[0])
			}
		})
	}
}

// Codex #17538 r3: the read-back must really run on another OS thread. The
// harness records both thread ids and refuses a run where they match.
func TestThreadReadbackUsesTwoThreads(t *testing.T) {
	for i := 0; i < 50; i++ {
		wt, rt, err := threadReadback(filepath.Join(t.TempDir(), "f"), []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if wt == rt {
			t.Fatalf("iteration %d: writer and reader ran on the same thread %d", i, wt)
		}
	}
}

// Codex #17538 r4: after a hard link made dst the same inode as src, a copy
// src->dst must not truncate src through dst, and the truth must hold the
// bytes actually moved, for every copy mechanism.
func TestRunCopyOntoAHardLinkOfTheSource(t *testing.T) {
	c := []byte("linked-source-bytes")
	for _, k := range []OpKind{OpReflink, OpSendfile, OpCopyFileRange} {
		t.Run(string(k), func(t *testing.T) {
			ws := t.TempDir()
			tr, _, err := Run(ws, []Op{
				{Kind: OpLink, Src: "s", Dst: "d", Content: []byte("first")},
				{Kind: k, Src: "s", Dst: "d", Content: c},
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(ws, "d"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(c) {
				t.Fatalf("d holds %q, want %q", got, c)
			}
			last := tr.Reads[len(tr.Reads)-1]
			if last.Path != filepath.Join(ws, "s") || last.SHA256 != sha(c) {
				t.Fatalf("source read %+v, want %s/s with %s", last, ws, sha(c))
			}
			w := tr.Writes[len(tr.Writes)-1]
			if w.Path != filepath.Join(ws, "d") || w.SHA256 != sha(c) {
				t.Fatalf("destination write %+v, want %s/d with %s", w, ws, sha(c))
			}
		})
	}
}

// Codex #17538 r6: an explicit io_uring op with default fields (no Via) still
// ran through an ordinary syscall, and must say so: the fallback is decided by
// the op's kind, so Exercised never counts io_uring coverage that did not run.
func TestRunIOUringFallbackIsByKind(t *testing.T) {
	ws := t.TempDir()
	for _, k := range []OpKind{OpIOUringWrite, OpIOUringRead, OpIOUringOpenat} {
		_, eff, err := Run(ws, []Op{{Kind: k, Path: string(k), Content: []byte("x")}})
		if err != nil {
			t.Fatal(err)
		}
		if eff[0].Fallback == "" || Exercised(eff)[k] != 0 {
			t.Errorf("%s with default fields: effective op %+v, want a Fallback and no exercised count", k, eff[0])
		}
	}
}
