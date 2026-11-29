// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Forge F0008 cases r-T and r-M (#18315): the build opens a file read-only,
// fanotify hashes it, and before the read the file changes where the handler
// sees no write: truncate(2) by path raises no close-write, and a writer on a
// mount the handler did not mark raises no event at all. A harvest that
// credits the open-time digest then signs bytes the build never read. On main
// 00b264b268 and ef0c0fe9a692 that was 20 of 20 iterations on ext4 and tmpfs,
// on 6.8.12 and 7.2.13. The handler here is given the hash and the change with
// no close-write between them, which is what the handler sees in both cases.
//
// iterations is the forge repro's per-cell count.
const holdsIterations = 20

// agedFor is longer than two ticks of the kernel's coarse clock, so the file is no longer racy.
const agedFor = 60 * time.Millisecond

var (
	holdsA = bytes.Repeat([]byte("a"), 4096)
	holdsB = bytes.Repeat([]byte("b"), 4096)
)

// agedFile writes content to a new file and waits until its timestamps are
// older than the racy window, as a file created before the build began is.
func agedFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(agedFor)
	return p
}

func holdsHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.reportsTID = true
	h.readThread = func(int) (taskID, error) { return taskID{tgid: 7, start: 500}, nil }
	h.SetBindOpen(func(int, uint64, uint64, uint64) bool { return true })
	return h, ws
}

// credited reports whether the harvest still carries the open-time digest of
// the file, by path and bound to the open.
func credited(h *Handler, p string, seq uint64, digest [32]byte) (byPath, bound bool) {
	paths, bounds := h.HarvestOpenDigests()
	d, ok := paths[p]
	byPath = ok && d == digest
	b, ok := bounds[uint32(seq)]
	bound = ok && b == digest
	return byPath, bound
}

func TestAReadOfAFileChangedAfterTheHashIsNotCreditedTheHash(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for _, c := range []struct {
		name   string
		change func(t *testing.T, p string)
	}{
		{"r-T truncate by path", func(t *testing.T, p string) {
			if err := os.Truncate(p, 0); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(p, 4096); err != nil {
				t.Fatal(err)
			}
		}},
		{"r-M a write the handler never sees, same size", func(t *testing.T, p string) {
			f, err := os.OpenFile(p, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteAt(holdsB, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"a one-byte same-size write", func(t *testing.T, p string) {
			f, err := os.OpenFile(p, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteAt([]byte("z"), 2000); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			wrongPath, wrongBound := 0, 0
			for i := 0; i < holdsIterations; i++ {
				h, ws := holdsHandler(t)
				p := agedFile(t, ws, "b-X", holdsA)
				openForBinding(t, h, p, 5)
				if byPath, bound := credited(h, p, 5, want); !byPath || !bound {
					t.Fatalf("control: an unchanged file lost its digest (by path %v, bound %v)", byPath, bound)
				}
				c.change(t, p)
				byPath, bound := credited(h, p, 5, want)
				if byPath {
					wrongPath++
				}
				if bound {
					wrongBound++
				}
			}
			if wrongPath+wrongBound != 0 {
				t.Errorf("the hash of the open was credited to a read of other bytes in %d of %d iterations by path, %d of %d bound",
					wrongPath, holdsIterations, wrongBound, holdsIterations)
			}
		})
	}
}

// A file modified within the clock's tick of the hash can be modified again
// within that tick with no timestamp showing it. Such a file is never trusted
// on its stat: it is hashed again.
func TestARacyFileIsHashedAgainNotTrustedOnItsTimestamps(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for i := 0; i < holdsIterations; i++ {
		h, ws := holdsHandler(t)
		p := filepath.Join(ws, "racy")
		if err := os.WriteFile(p, holdsA, 0o600); err != nil {
			t.Fatal(err)
		}
		openForBinding(t, h, p, 5) // no wait: the open follows the write at once
		if err := os.WriteFile(p, holdsB, 0o600); err != nil {
			t.Fatal(err)
		}
		if byPath, bound := credited(h, p, 5, want); byPath || bound {
			t.Fatalf("iteration %d: a digest of bytes the file no longer holds was kept (by path %v, bound %v)", i, byPath, bound)
		}
	}
}

// What changes the file's state and not its bytes keeps the digest: a chmod
// or a hard link moves ctime, and the harvest hashes again and finds the same
// bytes.
func TestAFileWhoseBytesAreUnchangedKeepsItsDigest(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for name, change := range map[string]func(t *testing.T, p string){
		"chmod":     func(t *testing.T, p string) { must(t, os.Chmod(p, 0o640)) },
		"hard link": func(t *testing.T, p string) { must(t, os.Link(p, p+".ln")) },
		"touch":     func(t *testing.T, p string) { must(t, os.Chtimes(p, time.Now(), time.Now())) },
		"nothing":   func(t *testing.T, p string) {},
		"rewritten with the same bytes": func(t *testing.T, p string) {
			must(t, os.WriteFile(p, holdsA, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, ws := holdsHandler(t)
			p := agedFile(t, ws, "kept", holdsA)
			openForBinding(t, h, p, 5)
			change(t, p)
			if byPath, bound := credited(h, p, 5, want); !byPath || !bound {
				t.Fatalf("the digest of unchanged bytes was dropped (by path %v, bound %v)", byPath, bound)
			}
		})
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
