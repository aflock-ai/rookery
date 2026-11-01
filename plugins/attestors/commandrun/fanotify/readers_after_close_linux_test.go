// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func deliverOpenPermBy(t *testing.T, h *Handler, path string, pid int) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	h.handleOne(&unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: int32(fd), Pid: int32(pid)})
}

// The digest the handler keeps for a written path is of an open queued after
// its last close-write, so it is what a process read only if every open that
// process made of the path came after that close-write. A reader of the
// earlier version, or a process that read both, is not one of them, and
// must not be handed the later version's digest (Codex on #16341).
func TestReadersAfterClose_OnlyProcessesWhoseEveryOpenFollowedTheLastClose(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "obj.o")
	if err := os.WriteFile(p, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, p, 2) // reads v1
	deliverOpenPermBy(t, h, p, 4) // reads v1, and v2 below
	if err := os.WriteFile(p, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverCloseWrite(t, h, p, 9)
	deliverOpenPermBy(t, h, p, 3) // reads v2 only
	deliverOpenPermBy(t, h, p, 4)

	got := h.ReadersAfterClose()
	if want := map[int]bool{3: true}; !reflect.DeepEqual(got[p], want) {
		t.Fatalf("ReadersAfterClose()[%s] = %v, want %v", p, got[p], want)
	}

	// A path with no close-write is not in the result: no open of it can be
	// shown to follow the bytes the digest holds.
	q := filepath.Join(ws, "never-written")
	if err := os.WriteFile(q, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, q, 5)
	if _, ok := h.ReadersAfterClose()[q]; ok {
		t.Fatalf("a path the handler saw no close-write of is in ReadersAfterClose")
	}
}

// OpenOrder gives, per closed path and pid, every open's queue sequence in
// order, so the tracer can tell which of a writer's own opens came after its
// close-write: its create, its close-write, then its read-back is a read of
// the bytes the digest holds (the paths family's read-back, #16308).
func TestOpenOrder_EveryOpenOfAPidInQueueOrder(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	p := filepath.Join(ws, "made")
	if err := os.WriteFile(p, []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, p, 7) // the create
	deliverCloseWrite(t, h, p, 7)
	deliverOpenPermBy(t, h, p, 7) // the read-back
	closed, opens, ok := h.OpenOrder()
	if !ok {
		t.Fatal("OpenOrder not ok with nothing lost")
	}
	c, isClosed := closed[p]
	if !isClosed {
		t.Fatalf("%s has no close-write in OpenOrder", p)
	}
	seqs := opens[p][7]
	if len(seqs) != 2 || !(seqs[0] < c && c < seqs[1]) {
		t.Fatalf("opens of pid 7 = %v around close-write %d; want one before and one after", seqs, c)
	}
}
