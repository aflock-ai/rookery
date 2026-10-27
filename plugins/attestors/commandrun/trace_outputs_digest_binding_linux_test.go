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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A proven product claims two things about one file: the trace saw it
// written, and these are its bytes. Checked through one lookup of the path
// and hashed through another, they can be two files: a file nobody wrote,
// renamed over the path between the identity check and the hash, would carry
// the written file's proof with its own digest. The check and the hash must
// read one descriptor. The swap runs at the hook
// TraceOutputs calls after its identity check and before its hash, on every
// path a proven digest comes from (the write loop, a close-write digest, and
// a close-write product left for the product attestor to hash).
func TestProvenDigestIsOfTheFileWhoseIdentityWasChecked(t *testing.T) {
	for _, source := range []string{"write", "close-write", "close-write-unresolved"} {
		t.Run(source, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now().Add(-time.Second)
			p := filepath.Join(dir, "out.dll")
			written := []byte("bytes the build wrote")
			if err := os.WriteFile(p, written, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := inodeGeneration(p); err != nil {
				t.Skip("no inode generation on this filesystem, so nothing is proven")
			}
			planted := filepath.Join(dir, "planted")
			if err := os.WriteFile(planted, []byte("bytes nobody wrote"), 0o644); err != nil {
				t.Fatal(err)
			}
			birth, _ := fileBirth(p)
			proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
				FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}}
			proc.noteWritten(idOf(t, p), birth)
			rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick),
				Processes: []ProcessInfo{proc}}
			// The write loop visits p first; a close-write product is checked
			// again after it, so its swap waits for that second visit.
			swapOn := 1
			switch source {
			case "close-write":
				swapOn = 2
				rc.fanotifyProductDigests = map[string][32]byte{p: sha256.Sum256(written)}
			case "close-write-unresolved":
				swapOn = 2
				rc.fanotifyUnresolvedProducts = map[string]bool{p: true}
			}

			swapped, visits := false, 0
			prev := beforeProductHash
			beforeProductHash = func(path string) {
				if path != p {
					return
				}
				if visits++; visits == swapOn {
					swapped = true
					if err := os.Rename(planted, p); err != nil {
						t.Errorf("swap: %v", err)
					}
				}
			}
			t.Cleanup(func() { beforeProductHash = prev })

			entry, product := rc.TraceOutputs()[p]
			if !swapped {
				t.Fatal("TraceOutputs never reached the hook between its identity check and its hash")
			}
			if !product {
				t.Fatal("the written file is not a product")
			}
			named := slices.Contains(rc.productsUnproven, p)
			got := entry.Digest["sha256"]
			// The descriptor opened for the identity check holds the written
			// file whatever is renamed over its name afterwards, so that file
			// is proven, with its own bytes.
			if named {
				t.Fatalf("the written file, opened before the swap, is named unproven: %v", rc.productsUnproven)
			}
			if want := fmt.Sprintf("%x", sha256.Sum256(written)); got != want {
				t.Fatalf("proven product's digest %q is not the written file's %q: the identity check and the hash read two files", got, want)
			}
		})
	}
}

// A written path that is gone when TraceOutputs looks has no file to prove.
// Listed with no digest under the plain trace-write-only source, the product
// attestor would hash whatever reappears at the name and sign it, unchecked
// and not named unproven. It is either named unproven or marked gone
// (trace-write-gone), which the product attestor never hashes
// (TestAWrittenPathGoneAtExportIsNeverHashedLater).
func TestWrittenPathGoneAtExportIsUnproven(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Second)
	p := filepath.Join(dir, "out.dll")
	if err := os.WriteFile(p, []byte("bytes the build wrote"), 0o644); err != nil {
		t.Fatal(err)
	}
	birth, _ := fileBirth(p)
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
		FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: countedWrite}}}}
	proc.noteWritten(idOf(t, p), birth)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: start.Add(-lagTick),
		Processes: []ProcessInfo{proc}}
	entry, listed := rc.TraceOutputs()[p]
	if !listed {
		return // not offered as a product at all
	}
	if entry.Digest == nil && entry.Source != "trace-write-gone" && !slices.Contains(rc.productsUnproven, p) {
		t.Fatalf("a written path gone at export is listed with no digest and not named unproven: whatever reappears there is hashed later as proven")
	}
}
