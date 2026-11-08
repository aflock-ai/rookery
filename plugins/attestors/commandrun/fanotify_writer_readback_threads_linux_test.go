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
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// Ported from #17395 (superseded by #17488's thread-by-thread pairing): npm
// extracts node_modules on libuv's pool threads and reads each package.json
// back on node's main thread. A read-back on another thread queued after the
// last close-write takes the digest; each negative below pins an invariant
// the pairing must hold whatever else changes around it.
const readBackPath = "/work/node_modules/getobject/package.json"

// recordedOpen is one open the tracer recorded: kernel time, thread (also its number in the
// handler's namespace), and whether it read and/or wrote.
type recordedOpen struct {
	ts          uint64
	tid         int
	read, write bool
}

// readBack is the writer process with the opens the tracer recorded.
func readBack(opens []recordedOpen) ProcessInfo {
	p := ProcessInfo{ProcessID: 43057, UnhashedOpens: []UnhashedOpen{{Path: readBackPath}}}
	p.noteWriteOpen(readBackPath)
	for _, o := range opens {
		p.noteOpenOrder(readBackPath, openOrder{ts: o.ts, tid: o.tid, nsTid: o.tid, read: o.read, write: o.write})
	}
	return p
}

// mergeReadBack merges with the handler's opens of the path by the process
// (queue sequence and thread) and its last close-write, and reports whether
// the process took the digest.
func mergeReadBack(t *testing.T, p ProcessInfo, queued []fanotify.Open, closed uint64) bool {
	t.Helper()
	final := sha256.Sum256([]byte(`{"name":"getobject","version":"0.1.0"}`))
	procs := []ProcessInfo{p}
	order := &fanotifyOrder{
		readers: map[string]map[int]bool{readBackPath: {}},
		closed:  map[string]uint64{readBackPath: closed},
		opens:   map[string]map[int][]fanotify.Open{readBackPath: {43057: queued}},
		threads: true,
	}
	mergeFanotifyDigests(procs, map[string][32]byte{readBackPath: final}, order)
	return procs[0].OpenedFiles[readBackPath][cryptoutil.DigestValue{Hash: crypto.SHA256}] == hex.EncodeToString(final[:])
}

func queuedBy(seq uint64, tid int) fanotify.Open { return fanotify.Open{Seq: seq, Tid: tid} }

func TestWriterReadBack_AcrossThreadsAfterTheCloseTakesTheDigest(t *testing.T) {
	p := readBack([]recordedOpen{{ts: 10, tid: 43070, write: true}, {ts: 50, tid: 43057, read: true}})
	if !mergeReadBack(t, p, []fanotify.Open{queuedBy(3, 43070), queuedBy(9, 43057)}, 5) {
		t.Fatal("writer's read-back on another thread, queued after the last close-write, was not given the digest")
	}
}

// The handler queued the read before the close-write: it may have read
// earlier bytes.
func TestWriterReadBack_AcrossThreadsReadBeforeTheCloseTakesNothing(t *testing.T) {
	p := readBack([]recordedOpen{{ts: 10, tid: 43070, write: true}, {ts: 50, tid: 43057, read: true}})
	if mergeReadBack(t, p, []fanotify.Open{queuedBy(3, 43070), queuedBy(4, 43057)}, 5) {
		t.Fatal("a read queued before the last close-write took the final digest")
	}
}

// A write open after a read: the read may be of bytes written later or earlier.
func TestWriterReadBack_AcrossThreadsWriteAfterReadTakesNothing(t *testing.T) {
	p := readBack([]recordedOpen{{ts: 10, tid: 43057, read: true}, {ts: 50, tid: 43070, write: true}})
	if mergeReadBack(t, p, []fanotify.Open{queuedBy(3, 43057), queuedBy(9, 43070)}, 5) {
		t.Fatal("a read that preceded a write open took the digest")
	}
}

// A write open queued after the last close-write: its own close-write, which
// would show its writes done, is not the one recorded.
func TestWriterReadBack_AcrossThreadsWriteOpenAfterTheCloseTakesNothing(t *testing.T) {
	p := readBack([]recordedOpen{
		{ts: 10, tid: 43070, write: true},
		{ts: 20, tid: 43071, write: true},
		{ts: 50, tid: 43057, read: true},
	})
	if mergeReadBack(t, p, []fanotify.Open{queuedBy(3, 43070), queuedBy(7, 43071), queuedBy(9, 43057)}, 5) {
		t.Fatal("a write open queued after the last close-write let a read take the digest")
	}
}

// A readable write-open (O_RDWR) on any thread: its read went through a
// descriptor opened before the writes.
func TestWriterReadBack_AcrossThreadsReadableWriteOpenTakesNothing(t *testing.T) {
	p := readBack([]recordedOpen{{ts: 10, tid: 43070, read: true, write: true}, {ts: 50, tid: 43057, read: true}})
	if mergeReadBack(t, p, []fanotify.Open{queuedBy(3, 43070), queuedBy(9, 43057)}, 5) {
		t.Fatal("an O_RDWR open's process took the digest")
	}
}

// The counts must agree thread by thread.
func TestWriterReadBack_AcrossThreadsUnpairedOpensTakeNothing(t *testing.T) {
	p := readBack([]recordedOpen{{ts: 10, tid: 43070, write: true}, {ts: 50, tid: 43057, read: true}})
	if mergeReadBack(t, p, []fanotify.Open{queuedBy(9, 43057)}, 5) {
		t.Fatal("two recorded opens against one handler open took the digest")
	}
}
