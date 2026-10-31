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
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// #14942 sibling: a write-open the tracer recorded as nil ("opened to write,
// not read") must not be overwritten by fanotify's open-time hash, which for
// an O_CREAT output is sha256(""). A write-open still open at stop has no
// close-write, so the handler cannot drop that digest for it.
func TestWrittenOpen_MergeLeavesWriteOpenUnobserved(t *testing.T) {
	const out = "/ws/out.bin"
	procs := []ProcessInfo{{ProcessID: 9, OpenedFiles: map[string]cryptoutil.DigestSet{out: nil}}}
	touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: sha256.Sum256(nil)})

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
// own descriptor, and the sibling may have read bytes the creator wrote
// after that. The merge claims the path from writeOpens and promotes no
// process's placeholder for it.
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
			touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: empty})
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
			touched, only, claimed := mergeFanotifyDigests(procs, map[string][32]byte{out: empty})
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
