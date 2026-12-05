// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"crypto/sha256"
	"errors"
	"os"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeWatch stands in for the eBPF write watch (#24600): a write count per
// file, which the test moves the way a kernel hook would.
type fakeWatch struct {
	mu      sync.Mutex
	counts  map[[2]uint64]uint64
	armed   map[[2]uint64]bool
	armErr  error
	off     bool
	unknown bool
	// hashed is set by the test's hash seam; armedBeforeHash records whether
	// every Arm came before it.
	hashed, armedAfterHash bool
}

func newFakeWatch() *fakeWatch {
	return &fakeWatch{counts: map[[2]uint64]uint64{}, armed: map[[2]uint64]bool{}}
}

func (w *fakeWatch) watch() WriteWatch {
	return WriteWatch{
		Runs: func() bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			return !w.off
		},
		Arm: func(dev, ino uint64) (uint64, bool, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.hashed {
				w.armedAfterHash = true
			}
			if w.off {
				return 0, false, nil
			}
			if w.armErr != nil {
				return 0, false, w.armErr
			}
			k := [2]uint64{dev, ino}
			w.armed[k] = true
			return w.counts[k], true, nil
		},
		Count: func(dev, ino uint64) (uint64, bool) {
			w.mu.Lock()
			defer w.mu.Unlock()
			k := [2]uint64{dev, ino}
			if w.unknown || !w.armed[k] {
				return 0, false
			}
			return w.counts[k], true
		},
	}
}

// write is a write the kernel hooks saw: the count moves, the bytes and the
// mtime do not (a store into an already dirty MAP_SHARED page, then the
// original bytes stored back).
func (w *fakeWatch) write(t *testing.T, p string) {
	t.Helper()
	var st unix.Stat_t
	must(t, unix.Stat(p, &st))
	w.mu.Lock()
	w.counts[[2]uint64{uint64(st.Dev), st.Ino}]++ //nolint:unconvert // Stat_t.Dev widths differ by GOARCH
	w.mu.Unlock()
}

func watchedHandler(t *testing.T, w *fakeWatch) (*Handler, string) {
	t.Helper()
	h, ws := holdsHandler(t)
	h.SetWriteWatch(w.watch())
	prev := watchableFS
	watchableFS = func(int) (bool, error) { return true, nil }
	t.Cleanup(func() { watchableFS = prev })
	return h, ws
}

// The residual RD-0003 left (#24600): a write the mtime does not show. The
// bytes and the mtime at harvest match the hash, and only the watch saw the
// write, so the digest is not credited and the read is named written.
func TestAWriteOnlyTheWatchSawIsNotCredited(t *testing.T) {
	want := sha256.Sum256(holdsA)
	w := newFakeWatch()
	h, ws := watchedHandler(t, w)
	p := agedFile(t, ws, "mapped", holdsA)
	openForBinding(t, h, p, 5)
	w.write(t, p)
	byPath, bound := credited(h, p, 5, want)
	if byPath || bound {
		t.Fatalf("a digest whose file the watch saw written was credited (by path %v, bound %v)", byPath, bound)
	}
	if !h.WrittenAfterHash()[p] {
		t.Fatalf("WrittenAfterHash = %v, want %s", h.WrittenAfterHash(), p)
	}
	if got := h.BoundVerdicts()[5]; got != whyWritten {
		t.Fatalf("BoundVerdicts[5] = %q, want %q", got, whyWritten)
	}
}

// No write after the hash: the watch's count is where the arm left it, and the
// digest stands, even when other files were written.
func TestAnUnwrittenWatchedFileKeepsItsDigest(t *testing.T) {
	want := sha256.Sum256(holdsA)
	w := newFakeWatch()
	h, ws := watchedHandler(t, w)
	other := agedFile(t, ws, "other", holdsA)
	p := agedFile(t, ws, "quiet", holdsA)
	w.write(t, p) // before the hash: the arm reads this count
	openForBinding(t, h, p, 5)
	w.write(t, other)
	byPath, bound := credited(h, p, 5, want)
	if !byPath || !bound {
		t.Fatalf("an unwritten file lost its digest (by path %v, bound %v); bound verdicts %v", byPath, bound, h.BoundVerdicts())
	}
}

// The watch is armed before the hash: a write between the two is a write after
// the arm, never one the hash and the arm both missed.
func TestTheWatchIsArmedBeforeTheHash(t *testing.T) {
	w := newFakeWatch()
	h, ws := watchedHandler(t, w)
	h.hashFn = func(fd int) ([32]byte, int64, error) {
		w.mu.Lock()
		w.hashed = true
		w.mu.Unlock()
		return hashFD(fd)
	}
	p := agedFile(t, ws, "order", holdsA)
	openForBinding(t, h, p, 5)
	if !w.hashed {
		t.Fatal("the open was not hashed")
	}
	if w.armedAfterHash || len(w.armed) != 1 {
		t.Fatalf("armed after the hash %v, armed %v: want one arm before it", w.armedAfterHash, w.armed)
	}
}

// Fail closed: an arm that failed (the map full) or a watch that cannot answer
// at harvest (a hook skipped a run) leaves no proof that nothing wrote the
// file, so the digest is not credited, and the read is named unverified.
func TestAWatchThatCannotAnswerCreditsNothing(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for _, c := range []struct {
		name string
		set  func(w *fakeWatch)
	}{
		{"arm failed", func(w *fakeWatch) { w.armErr = errors.New("fan_watch full") }},
		{"unknown at harvest", func(w *fakeWatch) { w.unknown = true }},
		// Not shown to be off the allowlist is not off it.
		{"filesystem not identified", func(*fakeWatch) {
			watchableFS = func(int) (bool, error) { return false, unix.EIO }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newFakeWatch()
			h, ws := watchedHandler(t, w)
			c.set(w)
			p := agedFile(t, ws, "x", holdsA)
			openForBinding(t, h, p, 5)
			byPath, bound := credited(h, p, 5, want)
			if byPath || bound {
				t.Fatalf("credited (by path %v, bound %v) with no answer from the watch", byPath, bound)
			}
			if !h.UnverifiedAtHarvest()[p] || h.BoundVerdicts()[5] != whyUnverified {
				t.Fatalf("unverified %v, bound %q: want both unverified", h.UnverifiedAtHarvest(), h.BoundVerdicts()[5])
			}
		})
	}
}

// A watch that cannot answer does not hide a write the mtime shows: the read
// is named written, the more exact reason, as without a watch.
func TestAnUnansweredWatchKeepsTheMtimeVerdict(t *testing.T) {
	w := newFakeWatch()
	w.unknown = true
	h, ws := watchedHandler(t, w)
	p := agedFile(t, ws, "touched", holdsA)
	openForBinding(t, h, p, 5)
	must(t, os.WriteFile(p, holdsA, 0o600))
	h.HarvestOpenDigests()
	if !h.WrittenAfterHash()[p] || h.BoundVerdicts()[5] != whyWritten {
		t.Fatalf("written %v, bound %q: want written", h.WrittenAfterHash(), h.BoundVerdicts()[5])
	}
}

// Where the watch cannot run (no hooks, a filesystem off the allowlist) the
// read keeps today's rule: the mtime check, no gap of its own.
func TestNoWatchKeepsTodaysRule(t *testing.T) {
	want := sha256.Sum256(holdsA)
	for _, c := range []struct {
		name string
		set  func(t *testing.T, w *fakeWatch)
	}{
		{"watch off", func(_ *testing.T, w *fakeWatch) { w.off = true }},
		{"filesystem off the allowlist", func(t *testing.T, _ *fakeWatch) {
			watchableFS = func(int) (bool, error) { return false, nil }
		}},
		// A watch that does not run has no filesystem to identify.
		{"watch off, filesystem not identified", func(_ *testing.T, w *fakeWatch) {
			w.off = true
			watchableFS = func(int) (bool, error) { return false, unix.EIO }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newFakeWatch()
			h, ws := watchedHandler(t, w)
			c.set(t, w)
			p := agedFile(t, ws, "y", holdsA)
			openForBinding(t, h, p, 5)
			if len(w.armed) != 0 {
				t.Fatalf("armed %v where the watch cannot run", w.armed)
			}
			byPath, bound := credited(h, p, 5, want)
			if !byPath || !bound {
				t.Fatalf("lost the digest (by path %v, bound %v) where today's rule credits it", byPath, bound)
			}
		})
	}
}

// The allowlist is the born ledger's: ext2/3/4, xfs, tmpfs. On btrfs stat's
// st_dev is the subvolume's, not the s_dev the hooks key by, so an arm there
// would watch a key no write reaches.
func TestWatchableFSIsTheBornLedgerAllowlist(t *testing.T) {
	for magic, want := range map[int64]bool{
		0xEF53: true, 0x58465342: true, 0x01021994: true,
		0x9123683E: false, // btrfs
		0x794c7630: false, // overlayfs
		0x6969:     false, // nfs
		0x65735546: false, // fuse
	} {
		if got := watchableMagic(magic); got != want {
			t.Errorf("watchableMagic(%#x) = %v, want %v", magic, got, want)
		}
	}
}
