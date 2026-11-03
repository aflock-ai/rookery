// jade:ring local
// Copyright 2026 The Rookery Contributors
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

	"golang.org/x/sys/unix"
)

// A hash-once ignore mark silences every later open of the inode it lands on,
// so it must land on the inode that was hashed. These drive handleOne with an
// open-perm event for a file outside the workspace and scratch (where hash-once
// applies), change the file while the handler is between its hash and its mark,
// and record what the kernel would have marked. The mark call is faked, so no
// privilege is needed: the fake resolves the object the call names exactly as
// fanotify_mark(2) would (pathname relative to dirfd, or dirfd itself when the
// pathname is NULL).

type ignoreMarkCall struct {
	flags uint
	ino   uint64 // the inode the call names; 0 when it names nothing
}

func recordMarks(t *testing.T, onAdd func()) *[]ignoreMarkCall {
	t.Helper()
	var calls []ignoreMarkCall
	prev := fanotifyMark
	fanotifyMark = func(_ int, flags uint, _ uint64, dirfd int, path string) error {
		if flags&unix.FAN_MARK_ADD != 0 && onAdd != nil {
			onAdd()
		}
		var st unix.Stat_t
		var err error
		if path == "" {
			err = unix.Fstat(dirfd, &st)
		} else {
			err = unix.Fstatat(dirfd, path, &st, 0)
		}
		c := ignoreMarkCall{flags: flags}
		if err == nil {
			c.ino = st.Ino
		}
		calls = append(calls, c)
		return nil
	}
	t.Cleanup(func() { fanotifyMark = prev })
	return &calls
}

func inoOf(t *testing.T, path string) uint64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func newIgnoreRaceHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	ws, outside := t.TempDir(), t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.ignoreOnce = true
	h.tempRoots = []string{ws + "/scratch"} // outside is neither workspace nor scratch
	return h, outside
}

// The finding (kernel lane, ignrace): rename(2) replaced the file while its
// open was being hashed and marked. A mark added by path lands on the new, never-hashed
// file, and the kernel then delivers none of its opens.
func TestTheIgnoreMarkLandsOnTheHashedFileWhenTheNameIsReplacedDuringTheHash(t *testing.T) {
	h, dir := newIgnoreRaceHandler(t)
	f, repl := filepath.Join(dir, "lib.h"), filepath.Join(dir, "lib.h.new")
	writeFile(t, f, []byte("the hashed bytes"))
	writeFile(t, repl, []byte("the replacement"))
	hashed := inoOf(t, f)
	// The rename lands between the hash's own check and the mark: a rename
	// during the hash changes the opened inode's ctime (its link count
	// drops), and the handler then rightly adds no mark at all.
	calls := recordMarks(t, func() {
		if err := os.Rename(repl, f); err != nil {
			t.Fatal(err)
		}
	})

	deliverOpenPerm(t, h, f)

	for _, c := range *calls {
		if c.flags&unix.FAN_MARK_ADD != 0 && c.ino != hashed {
			t.Fatalf("ignore mark added on inode %d, but the hashed file is inode %d (the replacement is %d): its opens would never be delivered", c.ino, hashed, inoOf(t, f))
		}
	}
	if len(*calls) == 0 {
		t.Fatal("precondition: no ignore mark was added for a hashed file outside the workspace")
	}
}

// The file changed after its bytes were read and before the handler checked
// it (here truncated): the digest is of no state the file holds, and a mark
// added now would never be cleared by that change. Neither is kept.
func TestAFileChangedDuringItsHashKeepsNoDigestAndNoMark(t *testing.T) {
	h, dir := newIgnoreRaceHandler(t)
	f := filepath.Join(dir, "lib.h")
	old := []byte("the bytes before the truncate, long enough to differ")
	writeFile(t, f, old)
	h.hashFn = func(fd int) ([32]byte, int64, error) {
		d, n, err := hashFD(fd)
		if terr := os.Truncate(f, 4); terr != nil {
			t.Fatal(terr)
		}
		return d, n, err
	}
	calls := recordMarks(t, nil)

	deliverOpenPerm(t, h, f)

	if d, ok := h.Digests()[f]; ok && d == sha256.Sum256(old) {
		t.Fatal("kept the digest of bytes the file no longer holds")
	}
	for _, c := range *calls {
		if c.flags&unix.FAN_MARK_ADD != 0 {
			t.Fatal("added an ignore mark for a file that changed during its hash: its next open would go unseen")
		}
	}
	if h.GetStats().HashRaces != 1 {
		t.Fatalf("HashRaces = %d, want 1", h.GetStats().HashRaces)
	}
}

// The file changed between the handler's check and the mark landing: the
// change raised its modify before the mark existed, so nothing clears the
// mark. It is taken off again, and the inode is never marked again. The
// opener, released next, reads the changed bytes, so the digest of the hashed
// ones goes too: the read is left unhashed.
func TestAFileChangedBeforeItsMarkLandedLosesTheMark(t *testing.T) {
	h, dir := newIgnoreRaceHandler(t)
	f := filepath.Join(dir, "lib.h")
	hashedBytes := []byte("the hashed bytes")
	writeFile(t, f, hashedBytes)
	calls := recordMarks(t, func() {
		fh, err := os.OpenFile(f, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fh.Write([]byte(" and more"))
		_ = fh.Close()
	})

	deliverOpenPerm(t, h, f)

	var added, removed bool
	for _, c := range *calls {
		added = added || c.flags&unix.FAN_MARK_ADD != 0
		removed = removed || c.flags&unix.FAN_MARK_REMOVE != 0
	}
	if !added {
		t.Fatal("precondition: no ignore mark was added")
	}
	if !removed {
		t.Fatal("the mark of a file changed before it landed was left in place: its next open would go unseen")
	}
	k := inodeKey{}
	{
		var st syscall.Stat_t
		if err := syscall.Stat(f, &st); err != nil {
			t.Fatal(err)
		}
		k = statInode(&st)
	}
	if _, held := h.ignoredInodes[k]; held {
		t.Fatal("the removed mark is still on the books")
	}
	if _, never := h.neverIgnore[k]; !never {
		t.Fatal("an inode written under its mark may be marked again")
	}
	if h.GetStats().IgnoreMarkRaces != 1 {
		t.Fatalf("IgnoreMarkRaces = %d, want 1", h.GetStats().IgnoreMarkRaces)
	}
	if d, ok := h.Digests()[f]; ok {
		t.Fatalf("kept a digest (%x, hashed bytes %x) for an open released to read bytes changed after the hash", d, sha256.Sum256(hashedBytes))
	}
}
