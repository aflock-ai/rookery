// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// A permission event reads its thread's start time on every open, but the
// thread's process only when the handler has not already seen that thread
// (same number, same start time). A thread's process never changes while it
// lives, so the second read of each open bought nothing and cost two procfs
// file reads per open (openstat-500k +21%, deepdir-256 +16% after #17488).
func TestThreadGroupReadsAKnownThreadsProcessOnce(t *testing.T) {
	h := &Handler{}
	starts := map[int]uint64{72: 500}
	tgids := map[int]int{72: 7}
	tgidReads := 0
	h.readStart = func(tid int) (uint64, error) {
		s, ok := starts[tid]
		if !ok {
			return 0, unix.ESRCH
		}
		return s, nil
	}
	h.readTgid = func(tid int) (int, error) {
		tgidReads++
		g, ok := tgids[tid]
		if !ok {
			return 0, unix.ESRCH
		}
		return g, nil
	}
	for seq := uint64(1); seq <= 3; seq++ {
		g, _, err := h.threadGroup(72, true, seq)
		if err != nil || g != 7 {
			t.Fatalf("open %d: tgid %d, err %v; want 7", seq, g, err)
		}
	}
	if tgidReads != 1 {
		t.Fatalf("read the process of a known thread %d times for 3 opens; want 1", tgidReads)
	}
	// A close-write from the proved thread is taken from the start time alone.
	if g, _, err := h.threadGroup(72, false, 4); err != nil || g != 7 {
		t.Fatalf("close-write: tgid %d, err %v; want 7", g, err)
	}
	if tgidReads != 1 {
		t.Fatalf("a close-write by a proved thread read its process again (%d reads)", tgidReads)
	}
	// The number now names a new thread (another start), in another process:
	// its process is read, never taken from the old entry.
	starts[72], tgids[72] = 900, 9
	if g, _, err := h.threadGroup(72, false, 5); err != errThreadReplaced {
		t.Fatalf("close-write by a replacement thread: tgid %d, err %v; want errThreadReplaced", g, err)
	}
	if g, _, err := h.threadGroup(72, true, 6); err != nil || g != 9 {
		t.Fatalf("the replacement's open: tgid %d, err %v; want 9", g, err)
	}
	// One read for the replacement's close-write (refused: its start differs)
	// and one for its open, which proves it. The old entry answered for neither.
	if tgidReads != 3 {
		t.Fatalf("the process was read %d times in all; want 3 (one, then one per event of the replacement)", tgidReads)
	}
}

// procThreadStart and procThreadTgid read the real files: this process's own
// main thread is the leader, its own process.
func TestProcThreadReadsStartAndTgid(t *testing.T) {
	tid := unix.Gettid()
	s, err := procThreadStart(tid)
	if err != nil || s == 0 {
		t.Fatalf("start of %d: %d, %v", tid, s, err)
	}
	g, err := procThreadTgid(tid)
	if err != nil || g != os.Getpid() {
		t.Fatalf("tgid of %d: %d, %v; want %d", tid, g, err, os.Getpid())
	}
	if _, err := procThreadStart(1 << 30); err == nil {
		t.Fatal("start of a tid no task holds read without error")
	}
}
