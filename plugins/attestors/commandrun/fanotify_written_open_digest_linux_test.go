// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// #14942 sibling: a write-open the tracer recorded as nil ("opened to write,
// not read") must not be overwritten by fanotify's open-time hash, which for
// an O_CREAT output is sha256(""). A write-open still open at stop has no
// close-write, so the handler cannot drop that digest for it.
func TestWrittenOpen_MergeLeavesWriteOpenUnobserved(t *testing.T) {
	const out = "/ws/out.bin"
	procs := []ProcessInfo{{ProcessID: 9, OpenedFiles: map[string]cryptoutil.DigestSet{out: nil}}}
	touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: sha256.Sum256(nil)}, nil)

	if ds := procs[0].OpenedFiles[out]; ds != nil {
		t.Fatalf("write-open now carries open-time digest %v; it must stay unobserved (nil)", ds)
	}
	if touched != 0 {
		t.Fatalf("touched = %d; leaving a write-open nil is not an upgrade", touched)
	}
	if _, ok := only[out]; ok {
		t.Fatal("a claimed write-open leaked into fanotifyOnlyDigests")
	}
	if !claimed[out] {
		t.Fatal("write-open not reported in writeOpenClaimed")
	}
}

// A write-open by ANY process makes fanotify's open-time hash for that path
// suspect for every process: a reader's entry, or an unhashed placeholder,
// must not take it either. Both process orders, since the merge walks them
// in sequence.
// A readable write-open (O_RDWR, O_CREAT, O_TRUNC, O_APPEND) leaves no nil
// OpenedFiles entry (its read is an unhashed placeholder), yet it is a write
// of the path like any other: fanotify's one open-time digest, taken at a
// sibling's read-only open, is not what the creator read back through its
// own descriptor. While the handler has seen no close-write of the path the
// sibling may have read bytes the creator wrote after that digest, and the
// handler re-checks only digests of paths it saw closed after a write. The
// merge claims the path from writeOpens and promotes no process's
// placeholder for it.
func TestWrittenOpen_ReadableWriteOpenClaimsThePathForEveryProcess(t *testing.T) {
	const out = "/root/.cache/go-build/ab/abcd-d"
	empty := sha256.Sum256([]byte("bytes at the sibling's open"))
	creator := func() ProcessInfo {
		p := ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: out}}}
		p.noteWriteOpen(out)
		return p
	}
	sibling := func() ProcessInfo {
		return ProcessInfo{ProcessID: 2, UnhashedOpens: []UnhashedOpen{{Path: out}}}
	}
	for name, procs := range map[string][]ProcessInfo{
		"creator first": {creator(), sibling()},
		"creator last":  {sibling(), creator()},
	} {
		t.Run(name, func(t *testing.T) {
			touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: empty}, nil)
			for _, p := range procs {
				if len(p.UnhashedOpens) != 1 || p.OpenedFiles[out] != nil {
					t.Errorf("pid %d: placeholder promoted with fanotify's open-time hash of a path a process opened O_RDWR: %+v", p.ProcessID, p)
				}
			}
			if touched != 0 || len(only) != 0 || !claimed[out] {
				t.Errorf("touched=%d only=%v claimed=%v; want 0, none, claimed", touched, only, claimed[out])
			}
		})
	}
}

// Once the handler has seen the path closed after a write, the digest it
// returns is of an open queued after that close-write, re-read at harvest
// and still the file's bytes: what a later reader read. That reader takes
// it, as a compiler's object read by the linker or a copied binary read by
// ld.so must, or the material is lost: with the born ledger the read is
// credited build-written and is no gap either (40 of 40 objects missing in
// TestFanotify_IntermediatesAreDeterministicMaterials; exec-indirect
// WRONG_DIGEST on main a876803209). The creator's own read-back went
// through a descriptor it opened before writing, so it still takes nothing,
// and the path is no write-only claim: the reader's digest is read-evidence.
func TestWrittenOpen_ReaderAfterAClosedWriteTakesTheDigest(t *testing.T) {
	const out = "/ws/obj/u0.o"
	final := sha256.Sum256([]byte("object 0\n"))
	creator := func() ProcessInfo {
		p := ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: out}}}
		p.noteWriteOpen(out)
		return p
	}
	reader := func() ProcessInfo {
		return ProcessInfo{ProcessID: 2, UnhashedOpens: []UnhashedOpen{{Path: out}}}
	}
	for name, procs := range map[string][]ProcessInfo{
		"creator first": {creator(), reader()},
		"creator last":  {reader(), creator()},
	} {
		t.Run(name, func(t *testing.T) {
			touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: final}, &fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}})
			for _, p := range procs {
				switch p.ProcessID {
				case 1:
					if len(p.UnhashedOpens) != 1 || p.OpenedFiles[out] != nil {
						t.Errorf("creator's read-back took the reader's digest: %+v", p)
					}
				case 2:
					if len(p.UnhashedOpens) != 0 || p.OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}] != hex.EncodeToString(final[:]) {
						t.Errorf("reader after the close-write was not given the digest: %+v", p)
					}
				}
			}
			if touched != 1 || len(only) != 0 || claimed[out] {
				t.Errorf("touched=%d only=%v claimed=%v; want 1, none, not claimed", touched, only, claimed[out])
			}
		})
	}
}

// A close-write does not show that every reader of the path opened it after
// the write. Process 2 read v1 (its own digest, or a placeholder), the
// O_RDWR writer replaced it with v2 and closed, and process 3 read v2, the
// open fanotify's digest is of. Only 3 is among the handler's readers after
// the close (Handler.ReadersAfterClose): it takes v2, and 2 keeps what it had
// (Codex on #16341).
func TestWrittenOpen_ReaderBeforeTheWriteKeepsWhatItRead(t *testing.T) {
	const out = "/ws/obj/u0.o"
	v2 := sha256.Sum256([]byte("v2"))
	own := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "v1-own"}
	for _, before := range []struct {
		name string
		proc ProcessInfo
	}{
		{"with its own digest", ProcessInfo{ProcessID: 2, OpenedFiles: map[string]cryptoutil.DigestSet{out: own}}},
		{"unhashed", ProcessInfo{ProcessID: 2, UnhashedOpens: []UnhashedOpen{{Path: out}}}},
	} {
		t.Run(before.name, func(t *testing.T) {
			writer := ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: out}}}
			writer.noteWriteOpen(out)
			after := ProcessInfo{ProcessID: 3, UnhashedOpens: []UnhashedOpen{{Path: out}}}
			procs := []ProcessInfo{writer, before.proc, after}
			touched, _, _ := mergeFanotifyDigests(procs, map[string][32]byte{out: v2}, &fanotifyOrder{readers: map[string]map[int]bool{out: {3: true}}})
			if got := procs[1]; !reflect.DeepEqual(got.OpenedFiles, before.proc.OpenedFiles) || len(got.UnhashedOpens) != len(before.proc.UnhashedOpens) {
				t.Errorf("the reader before the write was changed: %+v", got)
			}
			if got := procs[2].OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(v2[:]) || len(procs[2].UnhashedOpens) != 0 {
				t.Errorf("the reader after the close-write was not given v2: %+v", procs[2])
			}
			if procs[0].OpenedFiles[out] != nil || len(procs[0].UnhashedOpens) != 1 {
				t.Errorf("the writer's read-back took a digest: %+v", procs[0])
			}
			if touched != 1 {
				t.Errorf("touched = %d, want 1", touched)
			}
		})
	}
}

// A writer's own read-back through a separate later open (the paths family:
// create, close, reopen O_RDONLY and read) read the bytes the digest holds
// when that read open came after the writer's last close-write. The tracer's
// record of the process's opens of the path, in kernel time order and from
// one thread, is matched one for one with the handler's queue order for the
// pid. Without that the read stays unhashed, and the born ledger credits it
// build-written with no digest (WRONG_DIGEST on main d25a55006d+).
func TestWrittenOpen_WriterReadBackAfterItsCloseTakesTheDigest(t *testing.T) {
	const out = "/ws/made"
	built := sha256.Sum256([]byte("built"))
	const pid, closed = 7, 20
	for _, tc := range []struct {
		name  string
		opens []openOrder
		seqs  []uint64
		takes bool
	}{
		{"create, close, read", []openOrder{{ts: 1, tid: pid, write: true}, {ts: 2, tid: pid, read: true}}, []uint64{10, 30}, true},
		{"read-back through the creating O_RDWR open", []openOrder{{ts: 1, tid: pid, read: true, write: true}}, []uint64{10}, false},
		{"an earlier read of the old bytes", []openOrder{{ts: 1, tid: pid, read: true}, {ts: 2, tid: pid, write: true}, {ts: 3, tid: pid, read: true}}, []uint64{5, 10, 30}, false},
		{"a later O_RDWR read", []openOrder{{ts: 1, tid: pid, write: true}, {ts: 2, tid: pid, read: true, write: true}}, []uint64{10, 30}, false},
		{"the handler saw another count of opens", []openOrder{{ts: 1, tid: pid, write: true}, {ts: 2, tid: pid, read: true}}, []uint64{30}, false},
		{"two threads", []openOrder{{ts: 1, tid: pid, write: true}, {ts: 2, tid: pid + 1, read: true}}, []uint64{10, 30}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := ProcessInfo{ProcessID: pid, UnhashedOpens: []UnhashedOpen{{Path: out}}}
			w.noteWriteOpen(out)
			for _, o := range tc.opens {
				w.noteOpenOrder(out, o)
			}
			procs := []ProcessInfo{w}
			order := &fanotifyOrder{
				readers: map[string]map[int]bool{out: {}},
				closed:  map[string]uint64{out: closed},
				opens:   map[string]map[int][]fanotify.Open{out: {pid: queued(tc.seqs...)}},
			}
			touched, _, _ := mergeFanotifyDigests(procs, map[string][32]byte{out: built}, order)
			got := procs[0].OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}] == hex.EncodeToString(built[:]) && len(procs[0].UnhashedOpens) == 0
			if got != tc.takes || (touched == 1) != tc.takes {
				t.Fatalf("writer took the digest = %v (touched %d), want %v: %+v", got, touched, tc.takes, procs[0])
			}
		})
	}
}

// queued is the handler's opens of a path at these queue sequences, with no
// thread (a group without FAN_REPORT_TID).
func queued(seqs ...uint64) []fanotify.Open {
	out := make([]fanotify.Open, len(seqs))
	for i, s := range seqs {
		out[i] = fanotify.Open{Seq: s}
	}
	return out
}

// With FAN_REPORT_TID the handler names each open's thread, and the tracer
// names it in the same pid namespace (openOrder.nsTid), so a writer's opens
// are paired thread by thread. A JVM, libuv or rustc writes an output on a
// pool thread and reads it back on another: that read-back takes the digest
// when it was queued after the last close-write. Across threads a kernel
// timestamp and a queue position can disagree, so nothing is paired by count
// alone: Codex's counterexample on #17395 (tracer order W1, W2, R; queue
// order W1, R, close-write, W2) must refuse.
func TestWrittenOpen_WriterReadBackPairedThreadByThread(t *testing.T) {
	const out = "/ws/target/classes/Made.class"
	built := sha256.Sum256([]byte("built"))
	const pid, closed = 7, 20
	w := func(ts uint64, nsTid int) openOrder {
		return openOrder{ts: ts, tid: 1000 + nsTid, nsTid: nsTid, write: true}
	}
	r := func(ts uint64, nsTid int) openOrder {
		return openOrder{ts: ts, tid: 1000 + nsTid, nsTid: nsTid, read: true}
	}
	at := func(seq uint64, tid int) fanotify.Open { return fanotify.Open{Seq: seq, Tid: tid} }
	for _, tc := range []struct {
		name    string
		threads bool
		opens   []openOrder
		queued  []fanotify.Open
		takes   bool
	}{
		{"pool thread writes, main thread reads after the close", true,
			[]openOrder{w(1, 72), r(2, 71)}, []fanotify.Open{at(10, 72), at(30, 71)}, true},
		{"one thread: create, close, read", true,
			[]openOrder{w(1, 71), r(2, 71)}, []fanotify.Open{at(10, 71), at(30, 71)}, true},
		{"Codex: W1 W2 R traced, W1 R close W2 queued", true,
			[]openOrder{w(1, 72), w(2, 73), r(3, 71)}, []fanotify.Open{at(10, 72), at(15, 71), at(25, 73)}, false},
		{"the reading thread also read before the close", true,
			[]openOrder{r(1, 71), w(2, 72), r(3, 71)}, []fanotify.Open{at(5, 71), at(10, 72), at(30, 71)}, false},
		{"a thread the handler saw open another number of times", true,
			[]openOrder{w(1, 72), r(2, 71)}, []fanotify.Open{at(10, 72), at(30, 72)}, false},
		{"the tracer could not name a thread: two threads never pair", true,
			[]openOrder{w(1, 72), {ts: 2, tid: 1071, read: true}}, []fanotify.Open{at(10, 72), at(30, 71)}, false},
		{"the tracer could not name its one thread: paired as one thread", true,
			[]openOrder{{ts: 1, tid: 1071, write: true}, {ts: 2, tid: 1071, read: true}}, []fanotify.Open{at(10, 71), at(30, 71)}, true},
		{"a write open queued after the close-write", true,
			[]openOrder{w(1, 72), r(2, 71), w(3, 73)}, []fanotify.Open{at(10, 72), at(30, 71), at(40, 73)}, false},
		{"the read-back went through a readable write open", true,
			[]openOrder{w(1, 72), {ts: 2, tid: 1071, nsTid: 71, read: true, write: true}}, []fanotify.Open{at(10, 72), at(30, 71)}, false},
		{"threads not reported: two threads pair by count only, so never", false,
			[]openOrder{w(1, 72), r(2, 71)}, queued(10, 30), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ProcessInfo{ProcessID: pid, UnhashedOpens: []UnhashedOpen{{Path: out}}}
			p.noteWriteOpen(out)
			for _, o := range tc.opens {
				p.noteOpenOrder(out, o)
			}
			procs := []ProcessInfo{p}
			order := &fanotifyOrder{
				readers: map[string]map[int]bool{out: {}},
				closed:  map[string]uint64{out: closed},
				opens:   map[string]map[int][]fanotify.Open{out: {pid: tc.queued}},
				threads: tc.threads,
			}
			touched, _, _ := mergeFanotifyDigests(procs, map[string][32]byte{out: built}, order)
			got := procs[0].OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}] == hex.EncodeToString(built[:]) && len(procs[0].UnhashedOpens) == 0
			if got != tc.takes || (touched == 1) != tc.takes {
				t.Fatalf("writer took the digest = %v (touched %d), want %v: %+v", got, touched, tc.takes, procs[0])
			}
		})
	}
}

func TestWrittenOpen_MergeWriteOpenByOneProcessGuardsEveryProcess(t *testing.T) {
	const out = "/ws/out.bin"
	readerDigest := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "reader-own"}
	empty := sha256.Sum256(nil)
	writer := func() ProcessInfo {
		return ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{out: nil}}
	}
	reader := func() ProcessInfo {
		return ProcessInfo{ProcessID: 2, OpenedFiles: map[string]cryptoutil.DigestSet{out: readerDigest}}
	}
	placeholder := func() ProcessInfo {
		return ProcessInfo{ProcessID: 3, UnhashedOpens: []UnhashedOpen{{Path: out}}}
	}
	for name, procs := range map[string][]ProcessInfo{
		"writer first": {writer(), reader(), placeholder()},
		"writer last":  {reader(), placeholder(), writer()},
	} {
		t.Run(name, func(t *testing.T) {
			touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: empty}, &fanotifyOrder{readers: map[string]map[int]bool{out: {1: true, 2: true, 3: true}}})
			for _, p := range procs {
				if ds, ok := p.OpenedFiles[out]; ok && ds != nil && ds[cryptoutil.DigestValue{Hash: crypto.SHA256}] != "reader-own" {
					t.Errorf("pid %d took fanotify's open-time hash %v for a path another process opened to write", p.ProcessID, ds)
				}
				if p.ProcessID == 3 && (len(p.UnhashedOpens) != 1 || p.OpenedFiles[out] != nil) {
					t.Errorf("placeholder was promoted with the open-time hash: %+v", p)
				}
			}
			if touched != 0 || len(only) != 0 || !claimed[out] {
				t.Errorf("touched=%d only=%v claimed=%v; want 0, none, claimed", touched, only, claimed[out])
			}
		})
	}
}
