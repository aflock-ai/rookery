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

// The ptrace tracer records no open it cannot name: a JVM thread freeing a
// descriptor while javac's open of a checked-out source ran (fdChurned) left
// the open counted unproven and unrecorded. fanotify named the file anyway,
// from the descriptor the kernel handed it, and saw javac open it only after
// git's last close-write of it. git's write-only open claimed the path, so
// the digest went to no one and the path was no fanotify-only read either:
// the source vanished from the materials of 1 run in 150 (tracebench A/A,
// java-large) under a path-name-unproven gap every run carries. The opener
// the trace has no record of reads the bytes the handler's digest holds, and
// is given them.
func TestAnOpenTheTraceCouldNotNameIsTheFanotifyOpenersRead(t *testing.T) {
	const src = "/ws/checkout/src/app/G151.java"
	final := sha256.Sum256([]byte("package app;\n"))
	git := func() ProcessInfo {
		p := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{src: nil}}
		p.noteWriteOpen(src)
		return p
	}
	javac := func() ProcessInfo {
		return ProcessInfo{ProcessID: 2, OpenedFiles: map[string]cryptoutil.DigestSet{"/ws/checkout/src/app/G150.java": nil}}
	}
	order := func() *fanotifyOrder {
		return &fanotifyOrder{
			readers: map[string]map[int]bool{src: {2: true}},
			closed:  map[string]uint64{src: 5},
			opens:   map[string]map[int][]fanotify.Open{src: {1: queued(3), 2: queued(9)}},
		}
	}
	for name, procs := range map[string][]ProcessInfo{
		"writer first": {git(), javac()},
		"writer last":  {javac(), git()},
	} {
		t.Run(name, func(t *testing.T) {
			_, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{src: final}, order())
			for _, p := range procs {
				switch p.ProcessID {
				case 1:
					if ds, ok := p.OpenedFiles[src]; !ok || ds != nil {
						t.Errorf("the writer's write-only open took a digest: %+v", p.OpenedFiles)
					}
				case 2:
					if got := p.OpenedFiles[src][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(final[:]) {
						t.Errorf("javac's open, seen by fanotify after the close-write and not by the trace, is lost: %+v", p.OpenedFiles)
					}
				}
			}
			if len(only) != 0 || !claimed[src] {
				t.Errorf("only=%v claimed=%v; want none, claimed (git's write keeps it a product)", only, claimed[src])
			}
		})
	}
}

// An opener the trace has no record of whose opens are not all after the
// last close-write may have read an earlier version: it is given no digest,
// and it is not silently dropped either. The path stays the writer's claim
// and the open is counted as one the trace did not record.
func TestAnUnrecordedOpenerBeforeTheCloseIsNotGivenTheDigest(t *testing.T) {
	const src = "/ws/checkout/src/app/G151.java"
	final := sha256.Sum256([]byte("package app;\n"))
	procs := []ProcessInfo{
		{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{src: nil}},
		{ProcessID: 2},
	}
	order := &fanotifyOrder{
		readers: map[string]map[int]bool{src: {}},
		closed:  map[string]uint64{src: 5},
		opens:   map[string]map[int][]fanotify.Open{src: {1: queued(3), 2: queued(4)}},
	}
	_, _, _ = mergeFanotifyDigests(procs, map[string][32]byte{src: final}, order)
	if ds, ok := procs[1].OpenedFiles[src]; ok && ds != nil {
		t.Fatalf("an opener before the close-write was given the final digest: %v", ds)
	}
}
