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
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// `cp target/x.jar worker-jar/ && sha256sum worker-jar/x.jar` under the eBPF
// backend kept worker-jar/x.jar as a material and dropped it from the
// products in about three runs of four, with no gap (Adobe). cp opens a new
// destination O_WRONLY|O_CREAT|O_EXCL and fills it with FICLONE where the
// filesystem reflinks (xfs, btrfs), which no write hook counts, so the trace
// held a 0-byte write record by name and nothing more. sha256sum then read it,
// which sends the path through writtenInWindowAndSurvives, and with no counted
// write that judges the file's ctime (coarse clock) against the fine start: a
// copy made within a tick of the start looks older than the run and was
// dropped by a bare continue. ptrace credits the O_EXCL creation as a write of
// the file made (tracing_linux.go, openGrantsWrite branch); eBPF did not.
//
// These cases fix the times exactly: the file's ctime is after the coarse
// start and before the fine one, the window the drop lived in.

// createdFixture makes one file and returns a start whose fine reading is
// after the file's ctime and whose coarse reading is before it.
func createdFixture(t *testing.T) (dir, p string, start, coarse time.Time) {
	t.Helper()
	dir = t.TempDir()
	p = filepath.Join(dir, "worker-jar", "x.jar")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("PK\x03\x04 jar bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := identityFromInfo(info)
	if !ok {
		t.Skip("this platform's stat reports no ctime")
	}
	ctime := time.Unix(id.ctimeSec, id.ctimeNsec)
	return dir, p, ctime.Add(2 * time.Millisecond), ctime.Add(-2 * time.Millisecond)
}

// createdOpen is the eBPF openat event for an open of p that returned fd 3.
func createdOpen(t *testing.T, p string, flags uint32, writer uint8) *ebpf.OpenatEvent {
	t.Helper()
	id := idOf(t, p)
	return &ebpf.OpenatEvent{
		PID: 7, TGID: 7, FD: 3, Flags: flags, Path: p,
		Dev: id.dev, Ino: id.ino, Gen: id.gen, Mode: syscall.S_IFREG | 0o644,
		WriterState: writer,
	}
}

const (
	oWronly = 0o1
	oRdwr   = 0o2
	oCreat  = 0o100
	oExcl   = 0o200
	oTrunc  = 0o1000
)

func TestEBPFCreatedThenReadFileIsAProduct(t *testing.T) {
	for _, c := range []struct {
		name    string
		flags   uint32
		writer  uint8
		read    bool
		product bool
	}{
		// cp's new destination, then sha256sum: the Adobe case.
		{"O_CREAT|O_EXCL, then read", oWronly | oCreat | oExcl, ebpf.WriterStateNone, true, true},
		{"O_CREAT|O_EXCL, never read", oWronly | oCreat | oExcl, ebpf.WriterStateNone, false, true},
		// The kernel set FMODE_CREATED on this open (the born ledger saw
		// the inode born): the shell's `>` and cp's O_CREAT|O_TRUNC.
		{"O_CREAT|O_TRUNC that created the inode, then read", oWronly | oCreat | oTrunc, ebpf.WriterStateCreatedNow, true, true},
		// No creation shown: the open may have found a file someone else
		// made a moment before the start (a lock file, a database the
		// command only read). Its times decide, and they say it predates
		// the run (#15677).
		{"O_RDWR on an existing file, read", oRdwr, ebpf.WriterStateAbsent, true, false},
		{"O_CREAT without O_EXCL, not created by this open, read", oWronly | oCreat, ebpf.WriterStateAbsent, true, false},
		{"O_CREAT|O_TRUNC on a file born earlier, read", oWronly | oCreat | oTrunc, ebpf.WriterStateCleanAtOpen, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, p, start, coarse := createdFixture(t)
			pctx := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
			addEBPFWriteIntentLocked(pctx.getProcInfo(7), createdOpen(t, p, c.flags, c.writer))
			proc := *pctx.processes[7]
			if c.read {
				proc.OpenedFiles = map[string]cryptoutil.DigestSet{p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hexSHA256([]byte("read"))}}
			}
			rc := &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: []ProcessInfo{proc}}
			out := rc.TraceOutputs()
			got, ok := out[p]
			if ok != c.product {
				t.Fatalf("%s: product = %v, want %v (outputs %v)", p, ok, c.product, out)
			}
			if !ok {
				// Left out, and named: never dropped silently.
				if !slices.Contains(rc.productsDropped, p) {
					t.Errorf("%s left out of the products with no %s gap", p, GapProductsDropped)
				}
				return
			}
			if got.Digest == nil {
				t.Errorf("product carries no digest: %+v", got)
			}
			// Proven where the file's generation can be read back and
			// matches the open's; on a filesystem with none it is admitted
			// and named unproven, never dropped.
			if _, err := inodeGeneration(p); err == nil && slices.Contains(rc.productsUnproven, p) {
				t.Errorf("a file this run created is named unproven (%s)", rc.productsUnprovenReason[p])
			}
		})
	}
}

// A failed open created nothing, whatever its flags.
func TestEBPFFailedExclusiveOpenCreditsNothing(t *testing.T) {
	_, p, _, _ := createdFixture(t)
	ev := createdOpen(t, p, oWronly|oCreat|oExcl, ebpf.WriterStateCreatedNow)
	ev.FD = -17 // EEXIST
	rec := &ProcessInfo{}
	addEBPFWriteIntentLocked(rec, ev)
	if len(rec.writtenInodes) != 0 {
		t.Fatalf("a failed O_EXCL open was credited as a write: %v", rec.writtenInodes)
	}
}

// A file the command only read is a material and never a product, however
// near the start its times are.
func TestEBPFReadOnlyFileIsNotAProduct(t *testing.T) {
	dir, p, start, coarse := createdFixture(t)
	proc := ProcessInfo{ProcessID: 7, OpenedFiles: map[string]cryptoutil.DigestSet{
		p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hexSHA256([]byte("read"))},
	}}
	rc := &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: []ProcessInfo{proc}}
	if _, ok := rc.TraceOutputs()[p]; ok {
		t.Fatalf("a file the command only read became a product")
	}
}
