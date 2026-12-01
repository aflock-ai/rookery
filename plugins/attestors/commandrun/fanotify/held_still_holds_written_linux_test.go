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
	"testing"
	"time"
)

// Forge F0008 with a restoring writer (#24600): the build opens a file
// read-only, fanotify hashes A, a writer the handler cannot see changes the
// file to B, the build reads B, and the writer puts A back before harvest. The
// re-hash at harvest sees A and, before #24600, credited A to a read of B in
// every iteration. The bytes cannot tell; the write can. A held file whose
// modification time moved after the hash was written in the window, so its
// digest is not credited and the read is named a gap (written), whatever bytes
// it holds at harvest.
func TestAFileChangedAndRestoredAfterTheHashIsNotCredited(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for _, c := range []struct {
		name   string
		change func(t *testing.T, p string)
	}{
		{"r-M an unseen writer writes B then A", func(t *testing.T, p string) {
			f, err := os.OpenFile(p, os.O_WRONLY, 0)
			must(t, err)
			defer f.Close()
			_, err = f.WriteAt(holdsB, 0)
			must(t, err)
			_, err = f.WriteAt(holdsA, 0)
			must(t, err)
		}},
		{"r-T truncated by path, then A written back", func(t *testing.T, p string) {
			must(t, os.Truncate(p, 0))
			must(t, os.WriteFile(p, holdsA, 0o600))
		}},
		{"rewritten in place with the same bytes", func(t *testing.T, p string) {
			must(t, os.WriteFile(p, holdsA, 0o600))
		}},
		// No write, but the harvest cannot tell a utimes(2) from one: a false
		// gap, the fail-closed side.
		{"touched", func(t *testing.T, p string) {
			must(t, os.Chtimes(p, time.Now(), time.Now()))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			wrong := 0
			for i := 0; i < holdsIterations; i++ {
				h, ws := holdsHandler(t)
				p := agedFile(t, ws, "aba", holdsA)
				openForBinding(t, h, p, 5)
				c.change(t, p)
				byPath, bound := credited(h, p, 5, want)
				if byPath || bound {
					wrong++
					continue
				}
				if !h.WrittenAfterHash()[p] {
					t.Fatalf("WrittenAfterHash = %v, want %s", h.WrittenAfterHash(), p)
				}
				if got := h.BoundVerdicts()[5]; got != whyWritten {
					t.Fatalf("BoundVerdicts[5] = %q, want %q", got, whyWritten)
				}
				if got := h.ChangedAfterHash(); len(got) != 0 {
					t.Fatalf("a file holding the hashed bytes is reported changed: %v", got)
				}
			}
			if wrong != 0 {
				t.Errorf("the hash of A was credited after a write in the window in %d of %d iterations", wrong, holdsIterations)
			}
		})
	}
}

// A write that leaves other bytes is still "changed", the more exact reason.
func TestAFileWrittenToOtherBytesIsReportedChangedNotWritten(t *testing.T) {
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "b", holdsA)
	openForBinding(t, h, p, 5)
	must(t, os.WriteFile(p, holdsB, 0o600))
	h.HarvestOpenDigests()
	if !h.ChangedAfterHash()[p] || h.WrittenAfterHash()[p] {
		t.Fatalf("changed %v, written %v: want changed only", h.ChangedAfterHash(), h.WrittenAfterHash())
	}
	if got := h.BoundVerdicts()[5]; got != whyChanged {
		t.Fatalf("BoundVerdicts[5] = %q, want %q", got, whyChanged)
	}
}

// A write that lands during the harvest's own re-read, after its stat, still
// shows: the mtime taken after the re-read is checked too.
func TestAWriteDuringTheHarvestReReadIsNamedWritten(t *testing.T) {
	want := sha256.Sum256(holdsA)
	h, ws := holdsHandler(t)
	p := agedFile(t, ws, "during", holdsA)
	openForBinding(t, h, p, 5)
	prev := harvestHash
	harvestHash = func(fd int) ([32]byte, int64, error) {
		d, n, err := prev(fd)
		must(t, os.WriteFile(p, holdsA, 0o600)) // A again, after the bytes were read
		return d, n, err
	}
	defer func() { harvestHash = prev }()
	byPath, bound := credited(h, p, 5, want)
	if byPath || bound {
		t.Fatalf("a digest whose file was written during the re-read was credited (by path %v, bound %v)", byPath, bound)
	}
	if !h.WrittenAfterHash()[p] || h.BoundVerdicts()[5] != whyWritten {
		t.Fatalf("written %v, bound %q: want both written", h.WrittenAfterHash(), h.BoundVerdicts()[5])
	}
}
