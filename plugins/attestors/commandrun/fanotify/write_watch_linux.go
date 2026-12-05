// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import "golang.org/x/sys/unix"

// The write watch (#24600, design fanotify-read-back-by-file-identity.md 2.4,
// decided in fanotify-digest-still-holds-at-harvest.md). The harvest re-hash
// cannot see a write that put the hashed bytes back (A to B to A), and the
// mtime check misses one that moves no timestamp: a store through a writable
// MAP_SHARED mapping into an already dirty page, a writer that sets the mtime
// back, two writes inside one coarse clock tick. The eBPF tracer counts, per
// file the handler hashed, every event a write after the hash must pass: an
// open completing while the inode has a writer (i_writecount above 0, which a
// writable descriptor or a shared writable mapping keeps up, the opener's own
// included), a truncate's return, and the release of a write-mode file, from
// any task on the host. The handler arms the watch before it hashes and keeps
// the count; at harvest a moved count is a write in the window, so the digest
// is not credited (written), whatever bytes the file holds. A watch that
// cannot answer (an arm refused, a hook that skipped a run) credits nothing
// (unverified). Where no watch runs (ptrace, hooks that did not attach, a
// filesystem off the allowlist) the read keeps today's rule: the bytes and
// the mtime, with RD-0003's residual.

// WriteWatch is the in-kernel write watch the eBPF tracer keeps
// (ebpf.Consumer.ArmWriteWatch). dev is in stat(2)'s encoding.
type WriteWatch struct {
	// Runs reports whether the watch runs at all on this kernel (every hook
	// attached with readable misses). False: today's rule, nothing armed.
	Runs func() bool
	// Arm watches the file and returns its write count now. armed false with
	// no error: the watch does not run (today's rule applies). An error: it
	// runs and could not watch this file (the read is not credited).
	Arm func(dev, ino uint64) (count uint64, armed bool, err error)
	// Count is the file's write count at the end of the trace; ok false when
	// the watch cannot vouch for it (not armed, or a hook skipped a run).
	Count func(dev, ino uint64) (count uint64, ok bool)
}

// SetWriteWatch sets the watch every later hash is armed on. Call before Run.
func (h *Handler) SetWriteWatch(w WriteWatch) {
	if w.Runs == nil || w.Arm == nil || w.Count == nil {
		h.writeWatch.Store(nil)
		return
	}
	h.writeWatch.Store(&w)
}

type watchState uint8

const (
	watchNone   watchState = iota // no watch on the file: today's rule
	watchArmed                    // armed before the hash; writes is the count then
	watchFailed                   // the watch runs and could not arm this file
)

// armWatch arms the write watch on the file fd names, before it is hashed, and
// records the outcome in snap.
func (h *Handler) armWatch(fd int, snap hashSnap) hashSnap {
	w := h.writeWatch.Load()
	if w == nil || !w.Runs() {
		return snap
	}
	watchable, err := watchableFS(fd)
	if err != nil {
		// Not shown to be off the allowlist: no proof the file was watched.
		snap.watch = watchFailed
		return snap
	}
	if !watchable {
		return snap
	}
	n, armed, err := w.Arm(snap.dev, snap.ino)
	switch {
	case err != nil:
		snap.watch = watchFailed
	case armed:
		snap.watch, snap.writes = watchArmed, n
	}
	return snap
}

// watchVerdict is the watch's say on a digest whose bytes still match: holdOK
// when it saw no write after the arm, or keeps no watch on the file.
func (v *verifier) watchVerdict(snap hashSnap) holdVerdict {
	switch snap.watch {
	case watchFailed:
		return holdUnverified
	case watchArmed:
		if v.watch == nil {
			return holdUnverified
		}
		n, ok := v.watch.Count(snap.dev, snap.ino)
		if !ok {
			return holdUnverified
		}
		if n != snap.writes {
			return holdWritten
		}
	}
	return holdOK
}

// watchableFS reports whether the file fd names is on a filesystem the watch
// covers (watchableMagic); an error when fstatfs(2) could not say. A variable
// so a test can choose.
var watchableFS = func(fd int) (bool, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return false, err
	}
	return watchableMagic(int64(st.Type)), nil //nolint:unconvert // Statfs_t.Type widths differ by GOARCH
}

// watchableMagic is the born ledger's s_magic allowlist (openat_kprobe.bpf.c,
// CILOCK_EXT4_MAGIC and its neighbours): filesystems whose bytes change only
// through a local struct file or a truncate, and whose stat(2) st_dev is the
// s_dev the hooks key by. btrfs (st_dev is the subvolume's), overlayfs (a
// write straight into a backing layer touches another inode), NFS, FUSE, 9p
// and virtiofs (no local writer) are off it: no watch is armed there.
func watchableMagic(magic int64) bool {
	switch magic {
	case 0xEF53, 0x58465342, 0x01021994: // ext2/3/4, xfs, tmpfs
		return true
	}
	return false
}
