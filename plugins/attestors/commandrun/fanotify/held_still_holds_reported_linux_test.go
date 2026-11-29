// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The path is reported, so the merge can name the gap.
func TestAChangedFileIsReportedByPath(t *testing.T) {
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "b-T", holdsA)
	openForBinding(t, h, p, 5)
	must(t, os.Truncate(p, 0))
	must(t, os.Truncate(p, 4096))
	h.HarvestOpenDigests()
	if !h.ChangedAfterHash()[p] {
		t.Fatalf("ChangedAfterHash = %v, want %s", h.ChangedAfterHash(), p)
	}
	if got := h.UnverifiedAtHarvest(); len(got) != 0 {
		t.Fatalf("a file that was checked is reported unverified: %v", got)
	}
}

// A file that is gone, or another file under the name, cannot be re-checked:
// a write the handler cannot see (truncate by path, an unmarked mount) may have
// come before the read, and the build then removed the evidence. No digest is
// credited silently (coordinator decision, 2026-11-29): the bound digest is
// dropped and the path is named, so the merge records the read as unhashed with
// a reason. The path digest in Digests() stays (the handler's own rules, and
// TestCloseWrite_ReusedInodeKeepsTheDeletedInputsDigest, require it); the
// integration drops it using RemovedBeforeHarvest.
func TestAGoneFileIsNotCreditedAndIsNamed(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for name, change := range map[string]func(t *testing.T, p string){
		"removed":      func(t *testing.T, p string) { must(t, os.Remove(p)) },
		"renamed away": func(t *testing.T, p string) { must(t, os.Rename(p, p+".old")) },
		"another file renamed over": func(t *testing.T, p string) {
			must(t, os.WriteFile(p+".new", holdsB, 0o600))
			must(t, os.Rename(p+".new", p))
		},
		"truncated by path, then removed (r-T and cleanup)": func(t *testing.T, p string) {
			must(t, os.Truncate(p, 0))
			must(t, os.Truncate(p, 4096))
			must(t, os.Remove(p))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, ws := holdsHandler(t)
			p := agedFile(t, ws, "x", holdsA)
			openForBinding(t, h, p, 5)
			change(t, p)
			if _, bound := credited(h, p, 5, want); bound {
				t.Fatal("a bound digest of a file that could not be re-checked was credited")
			}
			if !h.RemovedBeforeHarvest()[p] {
				t.Fatalf("RemovedBeforeHarvest = %v, want %s", h.RemovedBeforeHarvest(), p)
			}
			if got := h.ChangedAfterHash(); len(got) != 0 {
				t.Fatalf("reported changed: %v", got)
			}
		})
	}
}

// No exception for an open queued after the file's last close-write (review of
// #18315, round 2): the close-write says nothing of a write the handler cannot
// see after the open, such as a truncate by path before the read.
func TestAnOpenAfterTheLastCloseWriteIsNamedWhenTheFileIsGone(t *testing.T) {
	want := sha256.Sum256(holdsA)
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "obj.o", holdsA)
	deliverCloseWrite(t, h, p, 2)
	openForBinding(t, h, p, 50) // queued after the close-write (sequence 1)
	must(t, os.Truncate(p, 0))
	must(t, os.Truncate(p, 4096))
	must(t, os.Remove(p))
	if _, bound := credited(h, p, 50, want); bound {
		t.Fatal("a digest taken after the last close-write was credited although the file was changed and removed")
	}
	// The path digest of a close-written file is checked too (review of #18315,
	// round 5): the handler's own rule keeps it for a gone file, so the merge
	// must be told to drop it.
	if got := h.BoundVerdicts()[50]; got != "removed" {
		t.Fatalf("BoundVerdicts = %v, want 50 removed", h.BoundVerdicts())
	}
	if !h.RemovedBeforeHarvest()[p] {
		t.Fatalf("RemovedBeforeHarvest = %v, want %s: the path digest of a close-written file is still creditable", h.RemovedBeforeHarvest(), p)
	}
}

// The rehash must be of the file that was hashed: a rename between the harvest's
// stat and its re-read can put another file with the same bytes under the name.
func TestAFileReplacedBetweenTheStatAndTheRereadIsNotTheFileThatWasRead(t *testing.T) {
	want := sha256.Sum256(holdsA)
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "swap", holdsA)
	openForBinding(t, h, p, 5)
	afterHarvestStat = func(path string) {
		must(t, os.WriteFile(path+".new", holdsA, 0o600))
		must(t, os.Rename(path+".new", path))
	}
	defer func() { afterHarvestStat = nil }()
	// The path digest stays in Digests() for a replaced file (the merge drops it
	// for a path in RemovedBeforeHarvest); the bound digest is dropped here.
	if _, bound := credited(h, p, 5, want); bound || !h.RemovedBeforeHarvest()[p] {
		t.Fatalf("the digest of one file was credited through another file's identical bytes (bound %v, removed %v)", bound, h.RemovedBeforeHarvest())
	}
}

// A file the build may rewrite (here: under the workspace) is hashed again at
// harvest whatever its stamps say, because a store through an established
// writable MAP_SHARED mapping of an already dirty page moves no stamp.
func TestAStoreThroughAnEstablishedMappingIsCaught(t *testing.T) {
	want := sha256.Sum256(holdsA)
	h, ws := holdsHandler(t)
	p := filepath.Join(ws, "mapped")
	must(t, os.WriteFile(p, holdsA, 0o600))
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	must(t, err)
	defer f.Close()
	m, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	must(t, err)
	defer syscall.Munmap(m)
	m[0] = 'a' // dirty the page
	time.Sleep(agedFor)
	openForBinding(t, h, p, 5)
	m[1] = 'z' // the page is already dirty: no fault, no timestamp
	if byPath, bound := credited(h, p, 5, want); byPath || bound {
		t.Fatalf("a store through an existing mapping was credited the hash (by path %v, bound %v)", byPath, bound)
	}
}

// What the check leaves alone is not reported at all.
func TestAnUnchangedFileIsNotReported(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, p string){
		"nothing": func(t *testing.T, p string) {},
		"chmod":   func(t *testing.T, p string) { must(t, os.Chmod(p, 0o640)) },
	} {
		t.Run(name, func(t *testing.T) {
			h, ws := holdsHandler(t)
			p := agedFile(t, ws, "kept", holdsA)
			openForBinding(t, h, p, 5)
			change(t, p)
			h.HarvestOpenDigests()
			if a, b := h.ChangedAfterHash(), h.UnverifiedAtHarvest(); len(a)+len(b) != 0 {
				t.Fatalf("reported: changed %v, unverified %v", a, b)
			}
		})
	}
}

// A store through an established writable mapping moves no timestamp, and a
// file outside the build's reach (read-only to it, owned by a service) can be
// changed that way too. No timestamp lets a held digest skip the re-read.
func TestAStoreIsCaughtOnAFileTheBuildCannotWrite(t *testing.T) {
	want := sha256.Sum256(holdsA)
	h, ws := holdsHandler(t)
	h.workspaceRoot = "/nonexistent-workspace" // the file is outside the workspace
	p := filepath.Join(ws, "shared-index")
	must(t, os.WriteFile(p, holdsA, 0o444))
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Skip("cannot open a 0444 file for writing here (running as non-root)")
	}
	defer f.Close()
	m, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	must(t, err)
	defer syscall.Munmap(m)
	m[0] = 'a'
	time.Sleep(agedFor)
	openForBinding(t, h, p, 5)
	m[1] = 'z'
	if byPath, bound := credited(h, p, 5, want); byPath || bound {
		t.Fatalf("a store into a file the build cannot write was credited the hash (by path %v, bound %v)", byPath, bound)
	}
}

// One path held by path and by open is hashed again once (HarvestOpenDigests).
func TestOnePathHeldTwiceIsHashedOnce(t *testing.T) {
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "twice", holdsA)
	openForBinding(t, h, p, 5)
	n := 0
	prev := harvestHash
	harvestHash = func(fd int) ([32]byte, int64, error) { n++; return prev(fd) }
	defer func() { harvestHash = prev }()
	d, b := h.HarvestOpenDigests()
	if len(d) != 1 || len(b) != 1 {
		t.Fatalf("digests %d, bound %d, want 1 and 1", len(d), len(b))
	}
	if n != 1 {
		t.Fatalf("the file was hashed %d times at harvest, want 1", n)
	}
}

// A harvest replaces the last one's verdicts: a file renamed away for one
// harvest and restored for the next is not still called removed, and its
// digest is credited (review of #18315, round 4).
func TestAHarvestDoesNotInheritTheLastOnesVerdicts(t *testing.T) {
	want := sha256.Sum256(holdsA)
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "back", holdsA)
	openForBinding(t, h, p, 5)
	must(t, os.Rename(p, p+".away"))
	if _, bound := credited(h, p, 5, want); bound || !h.RemovedBeforeHarvest()[p] {
		t.Fatalf("first harvest: bound %v, removed %v", bound, h.RemovedBeforeHarvest())
	}
	must(t, os.Rename(p+".away", p))
	byPath, bound := credited(h, p, 5, want)
	if !byPath || !bound {
		t.Fatalf("second harvest, file back: by path %v, bound %v", byPath, bound)
	}
	if got := h.RemovedBeforeHarvest(); len(got) != 0 {
		t.Fatalf("the second harvest inherited %v", got)
	}
	if got := h.BoundVerdicts(); len(got) != 0 {
		t.Fatalf("the second harvest inherited bound verdicts %v", got)
	}
}

// Two opens of one name keep their own cause (by FanSeq): an older open of a
// file that was replaced is removed, a newer open of the replacement changed.
func TestBoundVerdictsAreKeptPerOpen(t *testing.T) {
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "two", holdsA)
	openForBinding(t, h, p, 5)
	must(t, os.Rename(p, p+".old"))
	must(t, os.WriteFile(p, holdsA, 0o600)) // the replacement
	time.Sleep(agedFor)
	openForBinding(t, h, p, 9)
	must(t, os.Truncate(p, 0))
	must(t, os.Truncate(p, 4096))
	h.HarvestOpenDigests()
	got := h.BoundVerdicts()
	if got[5] != "removed" || got[9] != "changed" {
		t.Fatalf("BoundVerdicts = %v, want 5 removed and 9 changed", got)
	}
}
