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
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// buildWrittenReads is the born ledger's proof, per read, that the bytes a
// process read were written only by the build's own tasks. Pushgate's build
// accounting places a read of a file outside the repository only on it: a
// name the trace also saw written proves nothing (a file that predates the
// build, or that an outsider rewrote, has the same name). The proof exists
// for a read whatever became of its hash, so it is listed for hashed and
// unhashed opens alike, and only when EVERY read of the path by the process
// was creditable on one inode (a path's reads that disagree are not proven).
func TestBuildWrittenReadsListsOnlyReadsTheLedgerProved(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	off := ebpf.WritersCapture{Mode: ebpf.WritersModeOff, Reason: "fentry/security_file_receive: not attached"}
	stable := func(p string) ebpf.HashResult {
		return ebpf.HashResult{Path: p, Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}}
	}
	type open struct {
		state  uint8
		ino    uint64
		hashed bool
	}
	clean := func(uint64, uint64, uint32) (bool, bool, error) { return true, true, nil }
	tainted := func(uint64, uint64, uint32) (bool, bool, error) { return true, false, nil }
	for _, c := range []struct {
		name      string
		opens     []open
		cap       ebpf.WritersCapture
		lookup    func(uint64, uint64, uint32) (bool, bool, error)
		wroteSeen bool
		want      bool
	}{
		{"hashed, created, clean, write seen", []open{{ebpf.WriterStateCreatedNow, 42, true}}, on, clean, true, true},
		{"unhashed, created, clean, write seen", []open{{ebpf.WriterStateCreatedNow, 42, false}}, on, clean, true, true},
		{"created then clean at a later open, one inode", []open{{ebpf.WriterStateCreatedNow, 42, true}, {ebpf.WriterStateCleanAtOpen, 42, true}}, on, clean, true, true},
		{"hashed, tainted later", []open{{ebpf.WriterStateCreatedNow, 42, true}}, on, tainted, true, false},
		{"hashed, no write seen", []open{{ebpf.WriterStateCreatedNow, 42, true}}, on, clean, false, false},
		{"hashed, ledger off", []open{{ebpf.WriterStateCreatedNow, 42, true}}, off, clean, true, false},
		{"hashed, absent at open: it predates the build", []open{{ebpf.WriterStateAbsent, 42, true}}, on, clean, true, false},
		{"hashed, tainted at open", []open{{ebpf.WriterStateTaintedAtOpen, 42, true}}, on, clean, true, false},
		{"one read proven and one not", []open{{ebpf.WriterStateCreatedNow, 42, true}, {ebpf.WriterStateAbsent, 42, true}}, on, clean, true, false},
		{"the name led to two inodes", []open{{ebpf.WriterStateCreatedNow, 42, true}, {ebpf.WriterStateCreatedNow, 43, true}}, on, clean, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			const path = "/tmp/go-build1/b001/_pkg_.a"
			pctx := newDigestTestContext(t)
			for _, o := range c.opens {
				ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: path, Dev: 0x801, Ino: o.ino, Gen: 7, BornGen: 7, WriterState: o.state}
				res := fanotifyAuthoritativeResult(path)
				if o.hashed {
					res = stable(path)
				}
				recordEBPFOpenat(pctx, ev, res)
			}
			if c.wroteSeen {
				for _, o := range c.opens {
					pctx.processes[100].noteWritten(fileID{dev: 0x801, ino: o.ino, gen: 7}, time.Time{})
				}
			}
			applyWriterVerdicts(pctx.processes, c.cap, c.lookup)
			procs := pctx.procInfoArray()
			finalizeBuildWrittenReads(procs)
			got := slices.Contains(procs[0].BuildWrittenReads, path)
			if got != c.want {
				t.Fatalf("listed = %v, want %v (BuildWrittenReads %v)", got, c.want, procs[0].BuildWrittenReads)
			}
		})
	}
}

// A credit stood on dev and ino alone is voided when the number was reused:
// the same rule that voids the unhashed credit (voidAmbiguousWriterCredits)
// must void the listed read, or the list would prove what the gap does not.
func TestBuildWrittenReadsFollowAVoidedCredit(t *testing.T) {
	const path = "/tmp/x/out.o"
	pctx := newDigestTestContext(t)
	ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: path, Dev: 0x801, Ino: 42, Gen: 0, BornGen: 0, WriterState: ebpf.WriterStateCreatedNow}
	recordEBPFOpenat(pctx, ev, ebpf.HashResult{Path: path, Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}})
	pctx.processes[100].noteWritten(fileID{dev: 0x801, ino: 42}, time.Time{})
	applyWriterVerdicts(pctx.processes, ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true},
		func(uint64, uint64, uint32) (bool, bool, error) { return true, true, nil })
	procs := pctx.procInfoArray()
	voidAmbiguousWriterCredits(&procs[0], map[string]bool{path: true}, fanotifyReuse{})
	finalizeBuildWrittenReads(procs)
	if len(procs[0].BuildWrittenReads) != 0 {
		t.Fatalf("a credit voided by a reused inode number is still listed: %v", procs[0].BuildWrittenReads)
	}
}

// The list is on the v0.2 wire as interned path ids, sorted, and comes back
// from the wire unchanged. Pushgate reads the JSON key.
func TestBuildWrittenReadsSurviveTheV02Wire(t *testing.T) {
	rc := New()
	rc.Processes = []ProcessInfo{{ProcessID: 5, Program: "/usr/bin/ld", BuildWrittenReads: []string{"/tmp/b/_pkg_.a", "/tmp/a/x.o"}}}
	v := rc.ToV02()
	raw, err := json.Marshal(v.Processes[0])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	ids, _ := m["buildWrittenReads"].([]any)
	if len(ids) != 2 {
		t.Fatalf("buildWrittenReads on the wire = %v, want two path ids", m["buildWrittenReads"])
	}
	for _, id := range ids {
		n := int(id.(float64))
		if got := v.Paths[n]; got != "/tmp/b/_pkg_.a" && got != "/tmp/a/x.o" {
			t.Errorf("id %d names %q", n, got)
		}
	}
	back := FromV02(v)
	if !slices.Equal(back.Processes[0].BuildWrittenReads, []string{"/tmp/a/x.o", "/tmp/b/_pkg_.a"}) {
		t.Fatalf("round trip = %v, want the two paths sorted", back.Processes[0].BuildWrittenReads)
	}
}

// Go writes _pkg_.a.tmp, renames it to _pkg_.a, and the linker reads the new
// name. The proof stands on the inode (the ledger's key and the write
// record's), so the read is listed though the name was never opened for
// writing. The inverse: a name the build wrote, over which an outsider then
// renamed a file of its own, reads a different inode, and the build's write
// of the name proves nothing about it.
func TestBuildWrittenReadsFollowTheInodeAcrossARename(t *testing.T) {
	const (
		tmp = "/tmp/b001/_pkg_.a.tmp"
		dst = "/tmp/b001/_pkg_.a"
	)
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	clean := func(uint64, uint64, uint32) (bool, bool, error) { return true, true, nil }
	stable := func(p string) ebpf.HashResult {
		return ebpf.HashResult{Path: p, Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}}
	}
	run := func(t *testing.T, buildWrote func(*ptraceContext), readIno uint64, state uint8) []string {
		pctx := newDigestTestContext(t)
		buildWrote(pctx)
		// The reader is another process than the writer: the compiler writes
		// the file, the linker reads it. Only the write record, shared by the
		// trace, can tie the two.
		ev := &ebpf.OpenatEvent{PID: 101, TGID: 101, PPID: 1, Path: dst, Dev: 0x801, Ino: readIno, Gen: 7, BornGen: 7, WriterState: state}
		recordEBPFOpenat(pctx, ev, stable(dst))
		applyWriterVerdicts(pctx.processes, on, clean)
		procs := pctx.procInfoArray()
		finalizeBuildWrittenReads(procs)
		for _, p := range procs {
			if p.ProcessID == 101 {
				return p.BuildWrittenReads
			}
		}
		t.Fatalf("the reader (101) is not among the processes")
		return nil
	}
	writeOpen := func(path string, ino uint64) func(*ptraceContext) {
		return func(pctx *ptraceContext) {
			ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: path, Dev: 0x801, Ino: ino, Gen: 7, BornGen: 7,
				Flags: unix.O_WRONLY | unix.O_CREAT, WriterState: ebpf.WriterStateCreatedNow}
			recordEBPFOpenat(pctx, ev, stable(path))
			pctx.processes[100].noteWritten(fileID{dev: 0x801, ino: ino, gen: 7}, time.Time{})
		}
	}

	t.Run("written as .tmp, renamed, read under the new name", func(t *testing.T) {
		got := run(t, writeOpen(tmp, 42), 42, ebpf.WriterStateCleanAtOpen)
		if !slices.Contains(got, dst) {
			t.Fatalf("the renamed output is not listed: %v", got)
		}
	})
	t.Run("the name was written, an outsider renamed its own file over it", func(t *testing.T) {
		// The build wrote dst (inode 42); the outsider's file (inode 43,
		// never written by a traced task) now answers to dst. Only the write
		// record tells the two apart.
		got := run(t, writeOpen(dst, 42), 43, ebpf.WriterStateCleanAtOpen)
		if slices.Contains(got, dst) {
			t.Fatalf("a file the build never wrote is listed because the build wrote the name: %v", got)
		}
	})
}
