// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A kernel before 6.0 (RHEL 8's 4.18) rejects FAN_MARK_IGNORE with EINVAL.
// The handler then marks with FAN_MARK_IGNORED_MASK, which every fanotify
// kernel takes and which means the same for a file's inode mark, and keeps
// using it: one rejected call per handler, not one per inode (#15560).
func TestIgnoreMarkFallsBackToTheIgnoredMaskWhenTheKernelRejectsFanMarkIgnore(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		if flags&unix.FAN_MARK_IGNORE == unix.FAN_MARK_IGNORE {
			return unix.EINVAL
		}
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })

	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(inodeKey{1, 1}, -1, "/w/a", false, nil)
	h.maybeIgnoreInode(inodeKey{1, 2}, -1, "/w/b", false, nil)

	add := uint(unix.FAN_MARK_ADD)
	want := []uint{add | unix.FAN_MARK_IGNORE, add | unix.FAN_MARK_IGNORED_MASK, add | unix.FAN_MARK_IGNORED_MASK}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark flags = %#x, want %#x", calls, want)
	}
	if s := h.GetStats(); s.IgnoreMarksAdded != 2 || s.IgnoreMarkErrors != 0 {
		t.Fatalf("IgnoreMarksAdded=%d IgnoreMarkErrors=%d, want 2 and 0", s.IgnoreMarksAdded, s.IgnoreMarkErrors)
	}
}

// A kernel that takes FAN_MARK_IGNORE gets only FAN_MARK_IGNORE.
func TestIgnoreMarkUsesFanMarkIgnoreWhereTheKernelTakesIt(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })

	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(inodeKey{1, 1}, -1, "/w/a", false, nil)
	h.maybeIgnoreInode(inodeKey{1, 2}, -1, "/w/b", false, nil)

	f := uint(unix.FAN_MARK_ADD | unix.FAN_MARK_IGNORE)
	if want := []uint{f, f}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark flags = %#x, want %#x", calls, want)
	}
}

// A close-write of an inode the handler holds an ignore mark on removes the
// mark, with the flag that added it, so the next open is delivered (#15568).
// A file written once may be written again through a mapping, so it is
// never ignore-marked again; the close that found a live mark counts as an
// unobserved rewrite window.
func TestCloseWriteOfAnIgnoredInodeRemovesTheMark(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		var calls []uint
		prev := fanotifyMark
		fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
			calls = append(calls, flags)
			return nil
		}
		h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
		h.legacyIgnoreMask.Store(legacy)
		flag := uint(unix.FAN_MARK_IGNORE)
		if legacy {
			flag = unix.FAN_MARK_IGNORED_MASK
		}
		h.maybeIgnoreInode(inodeKey{1, 7}, -1, "/w/a", false, nil)
		h.unignoreWritten(inodeKey{1, 7}, -1)
		h.unignoreWritten(inodeKey{1, 8}, -1) // never ignored: no call
		h.maybeIgnoreInode(inodeKey{1, 7}, -1, "/w/a", false, nil)
		fanotifyMark = prev

		want := []uint{unix.FAN_MARK_ADD | flag, unix.FAN_MARK_REMOVE | flag}
		if !reflect.DeepEqual(calls, want) {
			t.Errorf("legacy=%v: mark flags = %#x, want %#x (no re-add after the write)", legacy, calls, want)
		}
		if s := h.GetStats(); s.IgnoreMarksRemoved != 1 || s.IgnoreMarkRemoveErrors != 0 || s.UnobservedRewriteWindows != 1 {
			t.Errorf("legacy=%v: removed=%d removeErrors=%d windows=%d, want 1, 0, 1", legacy, s.IgnoreMarksRemoved, s.IgnoreMarkRemoveErrors, s.UnobservedRewriteWindows)
		}
	}
}

// A mark the kernel will not remove leaves the file's next open undelivered:
// a material can go missing. The inode stays on the books so the next
// close-write retries, and each refusal is counted (a coverage gap, unlike
// a failed add). ENOENT says the kernel holds no such mark, so nothing is
// suppressed and there is nothing to retry.
func TestIgnoreMarkRemovalFailureIsCountedAndRetried(t *testing.T) {
	var removeErr error = unix.EBUSY
	removes := 0
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		if flags&unix.FAN_MARK_REMOVE != 0 {
			removes++
			return removeErr
		}
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(inodeKey{1, 7}, -1, "/w/a", false, nil)
	h.unignoreWritten(inodeKey{1, 7}, -1)
	if s := h.GetStats(); s.IgnoreMarkRemoveErrors != 1 || s.IgnoreMarksRemoved != 0 {
		t.Fatalf("after a refused removal: removeErrors=%d removed=%d, want 1 and 0", s.IgnoreMarkRemoveErrors, s.IgnoreMarksRemoved)
	}
	if _, held := h.ignoredInodes[inodeKey{1, 7}]; !held {
		t.Fatal("a refused removal dropped the inode from the books: no later close-write would retry it")
	}
	removeErr = nil
	h.unignoreWritten(inodeKey{1, 7}, -1)
	if s := h.GetStats(); removes != 2 || s.IgnoreMarksRemoved != 1 {
		t.Fatalf("the next close-write did not retry: removes=%d removed=%d", removes, s.IgnoreMarksRemoved)
	}
	if _, held := h.ignoredInodes[inodeKey{1, 7}]; held {
		t.Fatal("the inode is still on the books after its mark was removed")
	}

	removeErr = unix.ENOENT
	h.maybeIgnoreInode(inodeKey{1, 8}, -1, "/w/b", false, nil)
	h.unignoreWritten(inodeKey{1, 8}, -1)
	if s := h.GetStats(); s.IgnoreMarkRemoveErrors != 1 {
		t.Fatalf("ENOENT (no such mark) was counted as a refused removal: %d", s.IgnoreMarkRemoveErrors)
	}
	if _, held := h.ignoredInodes[inodeKey{1, 8}]; held {
		t.Fatal("ENOENT left the inode on the books")
	}
}

// Workers handle events concurrently, so an open queued before a file's
// close-write can reach maybeIgnoreInode after the close was handled. Its
// mark would hide the opens that read the new bytes, so it is not added;
// nor is any later one, and a close-write with no live mark is no window.
func TestAnOpenQueuedBeforeTheCloseWriteAddsNoMark(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.unignoreWritten(inodeKey{1, 7}, -1)                      // close-write queued 9th, handled first
	h.maybeIgnoreInode(inodeKey{1, 7}, -1, "/w/a", false, nil) // open queued 5th, handled after
	if len(calls) != 0 {
		t.Fatalf("an open queued before the close-write added a mark: %#x", calls)
	}
	h.maybeIgnoreInode(inodeKey{1, 7}, -1, "/w/a", false, nil) // nor an open after it
	if len(calls) != 0 {
		t.Fatalf("a written file was ignore-marked again: %#x", calls)
	}
	if s := h.GetStats(); s.UnobservedRewriteWindows != 0 {
		t.Fatalf("a close-write with no live mark counted %d windows", s.UnobservedRewriteWindows)
	}
}

// Inode numbers repeat across filesystems. A close-write of inode 7 on one
// device must not remove, or forget, the mark on inode 7 of another.
func TestCloseWriteOnAnotherDeviceLeavesTheMark(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(inodeKey{1, 7}, -1, "/w/a", false, nil)
	h.unignoreWritten(inodeKey{2, 7}, -1) // same number, other filesystem
	if _, held := h.ignoredInodes[inodeKey{1, 7}]; !held {
		t.Fatal("a close-write on another device dropped this file's ignore mark from the books")
	}
	h.unignoreWritten(inodeKey{1, 7}, -1)
	want := []uint{unix.FAN_MARK_ADD | unix.FAN_MARK_IGNORE, unix.FAN_MARK_REMOVE | unix.FAN_MARK_IGNORE}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark flags = %#x, want %#x", calls, want)
	}
}

// A writable shared mapping the eBPF tracer saw: a live mark is removed
// through a descriptor for its path once that is shown to be the inode,
// counted as a window (a coverage gap), and the inode is never marked
// again. Without a live mark nothing is counted. dev is st_dev, the
// encoding the eBPF events carry (#15594).
func TestSharedWritableMappingDropsAndBlocksTheMark(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	a := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(a, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ka := statKey(t, a)
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(ka, -1, a, false, nil)
	h.SharedWritableMapping(ka.dev, ka.ino)
	h.SharedWritableMapping(ka.dev, ka.ino+1000) // never marked
	h.maybeIgnoreInode(ka, -1, a, false, nil)
	want := []uint{unix.FAN_MARK_ADD | unix.FAN_MARK_IGNORE, unix.FAN_MARK_REMOVE | unix.FAN_MARK_IGNORE}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark calls = %#x, want %#x", calls, want)
	}
	if s := h.GetStats(); s.SharedWritesWhileIgnored != 1 || s.IgnoreMarksRemoved != 1 {
		t.Fatalf("sharedWritesWhileIgnored=%d removed=%d, want 1 and 1", s.SharedWritesWhileIgnored, s.IgnoreMarksRemoved)
	}
	var nilHandler *Handler
	nilHandler.SharedWritableMapping(1, 7) // nil-safe: no fanotify session
}

// A build tool's scratch file in a cache root (gcc's /tmp/cc*.s) is often
// unlinked before its close-write is handled, the event being delivered
// asynchronously. A deleted file has no other name to be read through, so
// it is still judged by the path it had: no window. The likely cause of a
// fanotify-rewrite-window gap on tracebench's c-make in 1 of 2 runs (#15568).
func TestARewriteOfADeletedCacheFileIsNoWindow(t *testing.T) {
	prev := fanotifyMark
	fanotifyMark = func(int, uint, uint64, int, string) error { return nil }
	t.Cleanup(func() { fanotifyMark = prev })
	cache := t.TempDir()
	p := filepath.Join(cache, "cc1.s")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	k := statKey(t, p)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{},
		SkipHash: func(s string) bool { return strings.HasPrefix(s, cache+"/") }}
	h.maybeIgnoreInode(k, -1, p, true, nil)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	h.unignoreWritten(k, int(f.Fd()))
	if s := h.GetStats(); s.UnobservedRewriteWindows != 0 || s.IgnoreMarksRemoved != 1 {
		t.Fatalf("windows=%d removed=%d, want 0 and 1", s.UnobservedRewriteWindows, s.IgnoreMarksRemoved)
	}
}

// The file was renamed since its mark was added, so its old path names
// nothing (or another file). A lookup that does not reach the inode says
// nothing about the mark: no removal is tried there, the inode stays on the
// books, the refusal is counted, and its next close-write removes the mark
// through the event's descriptor (review of #15574).
func TestSharedWritableMappingOfARenamedFileKeepsTheMarkOnTheBooks(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.WriteFile(a, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ka := statKey(t, a)
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(ka, -1, a, false, nil)
	for _, step := range []func() error{func() error { return os.Rename(a, b) }, func() error { return os.WriteFile(a, nil, 0o600) }} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
		h.SharedWritableMapping(ka.dev, ka.ino)
		if _, held := h.ignoredInodes[ka]; !held {
			t.Fatal("a removal through a path that no longer names the inode dropped its mark from the books")
		}
	}
	if len(calls) != 1 {
		t.Fatalf("a removal was tried through a path that is not the inode: %#x", calls)
	}
	if s := h.GetStats(); s.IgnoreMarkRemoveErrors != 2 {
		t.Fatalf("IgnoreMarkRemoveErrors = %d, want 2", s.IgnoreMarkRemoveErrors)
	}
	h.unignoreWritten(ka, -1)
	if _, held := h.ignoredInodes[ka]; held || len(calls) != 2 {
		t.Fatalf("the close-write did not remove the mark (calls %#x)", calls)
	}
}

func statKey(t *testing.T, path string) inodeKey {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return statInode(&st)
}

// Hash-once marks only what the build does not rewrite (#15568): nothing in
// the workspace or a scratch directory (the fixed ones and the build's own
// $TMPDIR, joined to its working directory when relative, symlinks
// resolved), and anything else, toolchains and system headers.
func TestBuildMayRewrite(t *testing.T) {
	h := &Handler{workspaceRoot: "/srv/build/ws", tempRoots: fixedTempRoots()}
	h.SetBuildTempDir("../tmp", "/srv/build/ws")
	for path, want := range map[string]bool{
		"/srv/build/ws/main.c":       true,
		"/srv/build/ws":              true,
		"/srv/build/wsx/main.c":      false,
		"/srv/build/tmp/cc1.s":       true,
		"/tmp/x":                     true,
		"/var/tmp/kmx/out.o":         true,
		"/dev/shm/sem":               true,
		"/usr/include/stdio.h":       false,
		"/usr/lib/jvm/lib/rt.jar":    false,
		"/home/u/.m2/repository/x.p": false,
	} {
		if got := h.buildMayRewrite(path, nil); got != want {
			t.Errorf("buildMayRewrite(%s) = %v, want %v", path, got, want)
		}
	}

	// A symlinked scratch directory: the events name the resolved path.
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "scratch")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	h = &Handler{workspaceRoot: "/srv/build/ws"}
	h.SetBuildTempDir(link, "/srv/build/ws")
	if !h.buildMayRewrite(filepath.Join(resolved, "a.o"), nil) {
		t.Errorf("a file in the resolved target of a symlinked $TMPDIR (%s -> %s) was markable", link, resolved)
	}

	// TMPDIR=/ makes every file scratch.
	h = &Handler{workspaceRoot: "/srv/build/ws"}
	h.SetBuildTempDir("/", "/srv/build/ws")
	if !h.buildMayRewrite("/usr/include/stdio.h", nil) {
		t.Error("TMPDIR=/ left a file markable")
	}
}

// A build-cache file (SkipHash) keeps its hash-once mark because it is
// never a material; its rewrite removes the mark but is no window and no
// gap: nothing it held could be missing from the materials. Whether it is
// cache is read from the path it has now, not the one it was marked
// through: renamed out of the cache, or with a second link that may name it
// from the workspace, its rewrite is a window like any other (review of
// #15574).
func TestARewriteOfACacheFileIsNoWindow(t *testing.T) {
	prev := fanotifyMark
	fanotifyMark = func(int, uint, uint64, int, string) error { return nil }
	t.Cleanup(func() { fanotifyMark = prev })
	dir := t.TempDir()
	cache, ws := filepath.Join(dir, "cache"), filepath.Join(dir, "ws")
	for _, d := range []string{cache, ws} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	skip := func(p string) bool { return strings.HasPrefix(p, cache+"/") }
	for _, tc := range []struct {
		name        string
		move        func(p string) error // after the mark, before the rewrite
		wantWindows uint64
	}{
		{"still in the cache", func(string) error { return nil }, 0},
		{"renamed into the workspace", func(p string) error { return os.Rename(p, filepath.Join(ws, filepath.Base(p))) }, 1},
		{"linked into the workspace", func(p string) error { return os.Link(p, filepath.Join(ws, filepath.Base(p))) }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.ReplaceAll(tc.name, " ", "-")
			p := filepath.Join(cache, name)
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			k := statKey(t, p)
			h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}, SkipHash: skip}
			h.maybeIgnoreInode(k, -1, p, true, nil)
			if err := tc.move(p); err != nil {
				t.Fatal(err)
			}
			cur := p
			if _, err := os.Stat(p); err != nil {
				cur = filepath.Join(ws, name)
			}
			f, err := os.Open(cur)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			h.unignoreWritten(k, int(f.Fd()))
			if s := h.GetStats(); s.UnobservedRewriteWindows != tc.wantWindows || s.IgnoreMarksRemoved != 1 {
				t.Fatalf("close-write: windows=%d removed=%d, want %d and 1", s.UnobservedRewriteWindows, s.IgnoreMarksRemoved, tc.wantWindows)
			}

			// The same through the mapping hook, which finds the file by the
			// path it was marked through.
			p2 := p + ".map"
			if err := os.WriteFile(p2, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			k2 := statKey(t, p2)
			h.maybeIgnoreInode(k2, -1, p2, true, nil)
			if err := tc.move(p2); err != nil {
				t.Fatal(err)
			}
			h.SharedWritableMapping(k2.dev, k2.ino)
			if s := h.GetStats(); s.SharedWritesWhileIgnored != tc.wantWindows {
				t.Fatalf("mapping: shared=%d, want %d; stats=%+v", s.SharedWritesWhileIgnored, tc.wantWindows, s)
			}
		})
	}
}

// Every close-write on the marked filesystems, a foreign process's
// included, puts its inode on the never-ignore list, so on a busy host the
// list would grow without bound. It is capped by MaxDigests. Past the cap
// the handler adds no hash-once mark at all: an inode it can no longer
// remember as written must not be marked, and a mark already live is still
// removed on its close-write (review of #15574, #15602).
func TestTheNeverIgnoreListIsBoundedAndFailsClosed(t *testing.T) {
	var calls []uint
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		calls = append(calls, flags)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}, MaxDigests: 3}
	h.maybeIgnoreInode(inodeKey{1, 100}, -1, "/w/live", false, nil)
	for i := uint64(1); i <= 10; i++ {
		h.unignoreWritten(inodeKey{1, i}, -1)
	}
	if n := len(h.neverIgnore); n > 3 {
		t.Fatalf("never-ignore list holds %d inodes past a cap of 3", n)
	}
	h.maybeIgnoreInode(inodeKey{1, 50}, -1, "/w/new", false, nil) // not remembered, so not markable
	h.unignoreWritten(inodeKey{1, 100}, -1)                       // the live mark still comes off
	want := []uint{unix.FAN_MARK_ADD | unix.FAN_MARK_IGNORE, unix.FAN_MARK_REMOVE | unix.FAN_MARK_IGNORE}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("mark calls past the cap = %#x, want %#x", calls, want)
	}
}

// The books are keyed by inode number, and a deleted file's mark goes with
// its inode while the entry stays. When the number comes back on a new file
// (gcc's /tmp/cc*.s do this within one build, measured on tracebench's
// c-make), that file's close-write finds the stale entry and the kernel
// answers ENOENT: there was no mark, so nothing was hidden and no window is
// counted.
func TestAStaleEntryForAReusedInodeIsNoWindow(t *testing.T) {
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, _ int, _ string) error {
		if flags&unix.FAN_MARK_REMOVE != 0 {
			return unix.ENOENT
		}
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	dir := t.TempDir()
	p := filepath.Join(dir, "header.h")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	k := statKey(t, p)
	h := &Handler{ignoreOnce: true, ignoredInodes: map[inodeKey]ignoreMark{}}
	h.maybeIgnoreInode(k, -1, p, false, nil)
	h.unignoreWritten(k, -1)
	h.ignoredInodes[k] = ignoreMark{path: p} // a second stale entry, for the mapping hook
	h.SharedWritableMapping(k.dev, k.ino)
	if s := h.GetStats(); s.UnobservedRewriteWindows != 0 || s.SharedWritesWhileIgnored != 0 || s.IgnoreMarkRemoveErrors != 0 {
		t.Fatalf("windows=%d shared=%d removeErrors=%d after removals the kernel answered ENOENT, want 0, 0, 0",
			s.UnobservedRewriteWindows, s.SharedWritesWhileIgnored, s.IgnoreMarkRemoveErrors)
	}
}
