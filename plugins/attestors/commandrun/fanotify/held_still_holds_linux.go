// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// A digest taken at open is evidence of what the build read only if the file
// still held those bytes when it read them. The handler sees a write only on
// a marked mount and only as a close-write, so it never sees truncate(2) by
// path, or a writer on a mount it did not mark (#18315, forge F0008 r-T and
// r-M: 20 of 20 iterations signed the open-time bytes for a read of others).
// So the harvest hashes the file again, after the group is closed, and keeps a
// held digest only if the bytes match. Timestamps are not trusted to skip the
// re-read (review of #18315, rounds 1 to 3): a coarse or whole-second clock
// hides a write inside the tick, and a store through an established writable
// MAP_SHARED mapping of an already dirty page, by a process the build does not
// own, moves no timestamp at all. The cost is one more read of every held
// file at harvest, once per path (the verifier caches), unmeasured: D-8's
// budget applies, and the write watch (design 2.4) would make it free.

// The bytes at harvest cannot show a write that put the hashed bytes back (A
// to B to A, #24600): the build may have read B. The write moves the file's
// modification time, so the harvest also compares the mtime the hash saw, and
// a held file written after its hash is not credited, whatever it holds
// (whyWritten). That is fail closed against a write the handler never sees
// (truncate by path, an unmarked mount) and costs a false gap for a utimes(2)
// of an input. It cannot see a store through a writable MAP_SHARED mapping
// into an already dirty page, which moves no timestamp, or a writer that sets
// the mtime back: the write watch sees those where it runs (eBPF, an
// allowlisted filesystem: write_watch_linux.go), and RD-0003 covers the rest.

// hashSnap is what identifies the file a digest was taken from, and its
// modification time at the hash.
type hashSnap struct {
	set       bool
	dev, ino  uint64
	mtimeSec  int64
	mtimeNsec int64
	// watch says whether the write watch was armed on the file before the
	// hash, and writes is its write count then (armWatch, #24600).
	watch  watchState
	writes uint64
}

// snapOf is the identity and mtime of the file st describes.
func snapOf(st *syscall.Stat_t) hashSnap {
	return hashSnap{set: true, dev: uint64(st.Dev), ino: uint64(st.Ino), //nolint:unconvert,gosec // Stat_t field widths differ across GOARCH
		mtimeSec: int64(st.Mtim.Sec), mtimeNsec: int64(st.Mtim.Nsec)} //nolint:unconvert // Timespec field widths differ across GOARCH
}

// writtenSince reports whether a file whose mtime is now sec.nsec was modified
// after snap. The harvest asks it of its stat and of the state after its
// re-read, so a write between the two is not missed.
func (snap hashSnap) writtenSince(sec, nsec int64) bool {
	return sec != snap.mtimeSec || nsec != snap.mtimeNsec
}

// boundHeld is a bound open's digest's file: the path it was read under, the
// file it was and its state at the hash.
type boundHeld struct {
	path string
	id   fileID
	snap hashSnap
}

// verifier checks held digests against the files as they are now. One per
// harvest: it keeps what it learned of each path, since a path is often held
// by many opens.
type verifier struct {
	live bool // the fanotify group is still open: re-reading a marked file would queue behind ourselves
	// watch is the write watch the hashes were armed on (nil: none set).
	watch *WriteWatch
	mu    sync.Mutex
	stat  map[string]statNow
	hash  map[string]hashNow
	// What failed, for the digests held by path (Digests), by path name:
	// changed: the file no longer holds the bytes hashed.
	// unverified: the check could not decide (not a regular file, unreadable).
	// removed: the file was gone, or another file, so it could not be re-checked.
	// written: the file holds the bytes hashed, but was written after the hash (#24600).
	changed, unverified, removed, written map[string]bool
	// boundWhy: the same for each bound open, by its FanSeq. Two opens of one
	// name can fail differently (an older open of a replaced file, a newer one
	// of the replacement), so a reason is kept per open, not per path.
	boundWhy map[uint32]string
}

// afterHarvestStat is a test seam: it runs between the harvest's stat of a path and its re-read.
var afterHarvestStat func(path string)

// The reasons a digest is not credited, in boundWhy and the verdict accessors.
const (
	whyChanged    = "changed"
	whyUnverified = "unverified"
	whyRemoved    = "removed"
	whyWritten    = "written"
)

type statNow struct {
	stx unix.Statx_t
	err error
}

type hashNow struct {
	digest [32]byte
	id     fileID
	after  unix.Timespec // the file's mtime after the re-read
	res    rehashResult
}

func newVerifier(live bool) *verifier {
	return &verifier{live: live, stat: map[string]statNow{}, hash: map[string]hashNow{},
		changed: map[string]bool{}, unverified: map[string]bool{}, removed: map[string]bool{}, written: map[string]bool{},
		boundWhy: map[uint32]string{}}
}

func (v *verifier) statPath(path string) statNow {
	if s, ok := v.stat[path]; ok {
		return s
	}
	var s statNow
	s.err = unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW,
		unix.STATX_TYPE|unix.STATX_INO|unix.STATX_SIZE|unix.STATX_MTIME|unix.STATX_CTIME|unix.STATX_BTIME, &s.stx)
	v.stat[path] = s
	return s
}

func (v *verifier) rehash(path string) hashNow {
	if h, ok := v.hash[path]; ok {
		return h
	}
	var h hashNow
	var st unix.Stat_t
	h.digest, h.id, st, h.res = hashRegularFileAfter(path)
	h.after = st.Mtim
	v.hash[path] = h
	return h
}

// holds is check for a path digest (Digests): a removed file keeps it, and the
// merge names the read through RemovedBeforeHarvest.
func (v *verifier) holds(path string, id fileID, snap hashSnap, digest [32]byte) bool {
	vd := v.check(path, id, snap, digest, nil)
	return vd == holdOK || vd == holdRemoved
}

// holdsBound is check for a bound digest: only a digest that was re-checked is
// credited. An open queued after the file's last close-write is no exception
// (review of #18315, round 2): the close-write says nothing of a write the
// handler cannot see after the open.
func (v *verifier) holdsBound(path string, id fileID, snap hashSnap, digest [32]byte, seq uint32) bool {
	return v.check(path, id, snap, digest, &seq) == holdOK
}

// check decides one digest. Coordinator decision (2026-11-29): no digest is
// credited silently. A file that is gone, or another file under the name,
// cannot be re-checked, and a write the handler cannot see (truncate by path,
// an unmarked mount) may have come before the read, with the evidence removed
// afterwards; such a digest is reported removed.
func (v *verifier) check(path string, id fileID, snap hashSnap, digest [32]byte, seq *uint32) holdVerdict {
	if !snap.set {
		return holdOK
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	verdict := v.verdict(path, id, snap, digest)
	why := ""
	switch verdict {
	case holdChanged:
		why = whyChanged
	case holdUnverified:
		why = whyUnverified
	case holdRemoved:
		why = whyRemoved
	case holdWritten:
		why = whyWritten
	}
	switch {
	case why == "":
	case seq != nil:
		v.boundWhy[*seq] = why
	case why == whyChanged:
		v.changed[path] = true
	case why == whyUnverified:
		v.unverified[path] = true
	case why == whyWritten:
		v.written[path] = true
	default:
		v.removed[path] = true
	}
	return verdict
}

type holdVerdict int

const (
	holdOK holdVerdict = iota
	holdChanged
	holdUnverified
	holdRemoved
	holdWritten
)

func (v *verifier) verdict(path string, id fileID, snap hashSnap, digest [32]byte) holdVerdict {
	s := v.statPath(path)
	switch s.err {
	case nil:
	case unix.ENOENT, unix.ENOTDIR:
		return holdRemoved
	default:
		return holdUnverified
	}
	if s.stx.Mode&unix.S_IFMT != unix.S_IFREG {
		return holdUnverified
	}
	haveBtime := id.btimeSec != 0 || id.btimeNsec != 0
	if s.stx.Ino != snap.ino ||
		haveBtime && s.stx.Mask&unix.STATX_BTIME != 0 && (s.stx.Btime.Sec != id.btimeSec || s.stx.Btime.Nsec != id.btimeNsec) {
		return holdRemoved // another file under the name
	}
	if afterHarvestStat != nil {
		afterHarvestStat(path)
	}
	if v.live {
		return holdUnverified // a marked file cannot be re-read while the group is open
	}
	h := v.rehash(path)
	switch {
	case h.res == rehashGone:
		return holdRemoved
	case h.res != rehashed:
		return holdUnverified
	case id != (fileID{}) && h.id != (fileID{}) && h.id != id:
		return holdRemoved // another file by the time it was read again
	case h.digest != digest:
		return holdChanged
	}
	// The mtime first: a write it shows is named written even when the watch
	// cannot answer.
	if snap.writtenSince(s.stx.Mtime.Sec, int64(s.stx.Mtime.Nsec)) ||
		snap.writtenSince(int64(h.after.Sec), int64(h.after.Nsec)) { //nolint:unconvert // Timespec field widths differ across GOARCH
		return holdWritten
	}
	return v.watchVerdict(snap)
}

// harvestVerdicts is what one harvest found wrong, copied from its verifier. A
// harvest replaces the last one's, so a file renamed away for one harvest and
// restored for the next is not still called removed.
type harvestVerdicts struct {
	changed, unverified, removed, written map[string]bool
	boundWhy                              map[uint32]string
}

// ChangedAfterHash is the paths whose digest by path the last harvest dropped
// because the file no longer held the bytes hashed (#18315).
func (h *Handler) ChangedAfterHash() map[string]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	return copySet(h.verdicts.changed)
}

// UnverifiedAtHarvest is the paths whose digest by path was dropped because the
// file could not be checked: not a regular file now, or unreadable (#18315).
func (h *Handler) UnverifiedAtHarvest() map[string]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	return copySet(h.verdicts.unverified)
}

// RemovedBeforeHarvest is the paths whose digest by path could not be
// re-checked at harvest because the file was gone or another file was under
// the name (#18315). The merge takes these digests out of what it credits.
func (h *Handler) RemovedBeforeHarvest() map[string]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	return copySet(h.verdicts.removed)
}

// WrittenAfterHash is the paths whose digest by path was dropped because the
// file was written after the hash (its modification time moved), though it
// held the hashed bytes again at harvest (#24600).
func (h *Handler) WrittenAfterHash() map[string]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	return copySet(h.verdicts.written)
}

// BoundVerdicts is, for each bound open (an open record's FanSeq) whose digest
// the last harvest did not credit, why: "changed", "unverified" or "removed".
func (h *Handler) BoundVerdicts() map[uint32]string {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	out := make(map[uint32]string, len(h.verdicts.boundWhy))
	for k, v := range h.verdicts.boundWhy {
		out[k] = v
	}
	return out
}

func copySet(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// newVerifierFor is a verifier for a harvest of this handler's digests.
func (h *Handler) newVerifierFor(live bool) *verifier {
	v := newVerifier(live)
	v.watch = h.writeWatch.Load()
	return v
}

// noteVerdicts records v's findings as the last harvest's.
func (h *Handler) noteVerdicts(v *verifier) {
	v.mu.Lock()
	hv := harvestVerdicts{changed: copySet(v.changed), unverified: copySet(v.unverified), removed: copySet(v.removed),
		written:  copySet(v.written),
		boundWhy: make(map[uint32]string, len(v.boundWhy))}
	for k, w := range v.boundWhy {
		hv.boundWhy[k] = w
	}
	v.mu.Unlock()
	h.digestMu.Lock()
	h.verdicts = hv
	h.digestMu.Unlock()
}

// HarvestOpenDigests is Digests and BoundDigests with one verifier, so a path
// held by path and by open is hashed again once, and with one set of verdicts.
func (h *Handler) HarvestOpenDigests() (map[string][32]byte, map[uint32][32]byte) {
	v := h.newVerifierFor(h.fd > 0 && !h.closed.Load())
	d := h.digestsWith(v)
	b := h.boundDigestsWith(v)
	h.noteVerdicts(v)
	return d, b
}
