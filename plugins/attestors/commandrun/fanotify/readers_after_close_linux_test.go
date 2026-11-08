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
	if len(seqs) != 2 || !(seqs[0].Seq < c && c < seqs[1].Seq) || seqs[0].Tid != 0 || seqs[1].Tid != 0 {
		t.Fatalf("opens of pid 7 = %v around close-write %d; want one before and one after, no thread", seqs, c)
	}
}

// Under FAN_REPORT_TID the kernel names a sender by its thread. Every check
// reads the sender as its process, and OpenOrder keeps each open's thread:
// a JVM or libuv pool thread writes a file the main thread reads back, and
// only the thread says which of the process's opens was the read (Codex on
// #17395: equal counts across threads do not order them).
func TestOpenOrder_ThreadsReportedKeepEachOpensThread(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.reportsTID = true
	h.readThread = func(tid int) (taskID, error) {
		if tid == 71 || tid == 72 {
			return taskID{tgid: 7, start: uint64(tid)}, nil
		}
		return taskID{}, unix.ESRCH
	}
	p := filepath.Join(ws, "Made.class")
	if err := os.WriteFile(p, []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, p, 72) // the pool thread's create
	deliverCloseWrite(t, h, p, 72)
	deliverOpenPermBy(t, h, p, 71) // the main thread's read-back
	if !h.ThreadsReported() {
		t.Fatal("ThreadsReported false with reportsTID set")
	}
	closed, opens, ok := h.OpenOrder()
	if !ok {
		t.Fatal("OpenOrder not ok with nothing lost")
	}
	got := opens[p][7]
	if len(got) != 2 || got[0].Tid != 72 || got[1].Tid != 71 || !(got[0].Seq < closed[p] && closed[p] < got[1].Seq) {
		t.Fatalf("opens of pid 7 = %+v around close-write %d; want thread 72 before it, thread 71 after", got, closed[p])
	}
	if len(opens[p]) != 1 {
		t.Fatalf("opens keyed by thread instead of process: %+v", opens[p])
	}
	if r := h.ReadersAfterClose()[p]; len(r) != 0 {
		t.Fatalf("pid 7 opened the path before its close-write too, yet is a reader after it: %v", r)
	}
}

// A close-write whose thread is gone before the event is read cannot be
// placed by the number: it may be a later thread's. It is held as an exited
// closer's, under the process last seen for that thread, for the close record
// to decide; it is never hashed as that process's, and the path is written.
func TestThreadGoneCloseWriteIsHeldNotTaken(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.reportsTID = true
	alive := true
	h.readThread = func(tid int) (taskID, error) {
		if tid == 72 && alive {
			return taskID{tgid: 7, start: 500}, nil
		}
		return taskID{}, unix.ESRCH
	}
	p := filepath.Join(ws, "out.o")
	if err := os.WriteFile(p, []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, p, 72)
	alive = false
	deliverCloseWrite(t, h, p, 72)
	if _, w := h.written[p]; !w {
		t.Fatal("the gone thread's close-write did not mark the path written")
	}
	if len(h.exited) != 1 || h.exited[0].Pid != 7 || h.exited[0].Path != p {
		t.Fatalf("held closes = %+v; want one for %s under pid 7", h.exited, p)
	}
	if _, cw := h.closeWriteDigests[p]; cw {
		t.Fatal("a close-write by a gone thread was hashed as its process's")
	}
	_, opens, _ := h.OpenOrder()
	if len(opens[p][7]) != 1 {
		t.Fatalf("opens = %+v; want pid 7's one open", opens[p])
	}
	deliverOpenPermBy(t, h, p, 99) // an opener never mapped: the order is incomplete
	if _, _, ok := h.OpenOrder(); ok {
		t.Fatal("OpenOrder ok after an open whose opener could not be named")
	}
}

// A close-write is queued with its thread's number, and the thread may have
// exited and the number gone to a new thread, in another process, before the
// event is read (Codex on #17488). /proc then resolves the number, to the
// wrong process. The handler takes a close-write's process only for a thread
// a permission event proved, same number and same start time; any other is
// held for the close record, under the process last proved for the number.
// The old thread's close-write is still queued when its number goes to a new
// thread of another process, and a worker reaches the new thread's open
// (queued after the close-write) first (Codex round 2 on #17488). That proof
// came after the close-write in the queue, so it shows nothing about who
// queued it: the close is held, not taken as the new thread's process.
func TestReplacementsLaterOpenDoesNotProveAnEarlierCloseWrite(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.reportsTID = true
	h.readThread = func(tid int) (taskID, error) {
		if tid == 72 {
			return taskID{tgid: 9, start: 900}, nil // the replacement, in process 9
		}
		return taskID{}, unix.ESRCH
	}
	p := filepath.Join(ws, "out.o")
	if err := os.WriteFile(p, []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	open := func(seq uint64) {
		fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		h.handleEvent(&unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: int32(fd), Pid: 72}, seq)
	}
	closeWrite := func(seq uint64) {
		fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		h.handleEvent(&unix.FanotifyEventMetadata{Mask: unix.FAN_CLOSE_WRITE, Fd: int32(fd), Pid: 72}, seq)
	}
	open(20)       // the replacement's open, queued after the close-write, handled first
	closeWrite(10) // the old thread's close-write
	if _, hashed := h.closeWriteDigests[p]; hashed {
		t.Fatal("a close-write was taken as the process of a thread proved only by a later-queued open")
	}
	if len(h.exited) != 1 || h.exited[0].Pid != 9 {
		t.Fatalf("held closes = %+v; want the close held for the close record", h.exited)
	}
}

func TestReusedThreadNumberCloseWriteIsHeldNotTaken(t *testing.T) {
	for _, tc := range []struct {
		name     string
		openedBy bool   // thread 72 opened the path first (a permission event proved it)
		closer   taskID // what /proc says thread 72 is at the close-write
		taken    bool
		heldPid  int
	}{
		{"the proved thread closes", true, taskID{tgid: 7, start: 500}, true, 0},
		{"the number is a new thread of another process", true, taskID{tgid: 9, start: 900}, false, 7},
		{"the number is a new thread of the same process", true, taskID{tgid: 7, start: 900}, false, 7},
		{"a thread no permission event proved", false, taskID{tgid: 7, start: 500}, false, 72},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			h := newWrittenTestHandler(t, ws)
			h.reportsTID = true
			now := taskID{tgid: 7, start: 500}
			h.readThread = func(tid int) (taskID, error) {
				if tid == 72 {
					return now, nil
				}
				return taskID{}, unix.ESRCH
			}
			p := filepath.Join(ws, "out.o")
			if err := os.WriteFile(p, []byte("built"), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.openedBy {
				deliverOpenPermBy(t, h, p, 72)
			}
			now = tc.closer
			deliverCloseWrite(t, h, p, 72)
			if _, w := h.written[p]; !w {
				t.Fatal("the close-write did not mark the path written")
			}
			_, hashed := h.closeWriteDigests[p]
			if hashed != tc.taken {
				t.Fatalf("close-write hashed as a process's = %v, want %v", hashed, tc.taken)
			}
			if tc.taken {
				if len(h.exited) != 0 {
					t.Fatalf("a proved thread's close-write was held: %+v", h.exited)
				}
				return
			}
			if len(h.exited) != 1 || h.exited[0].Pid != tc.heldPid {
				t.Fatalf("held closes = %+v; want one under pid %d", h.exited, tc.heldPid)
			}
		})
	}
}

// An open whose thread /proc could not read for a reason other than the
// thread being gone (EMFILE, a read error) is an open of some process the
// order does not hold. A reader whose earlier open went unnamed would
// otherwise look like one that opened the path only after its close-write
// (Codex round 3 on #17488): no order is shown at all.
func TestUnnamedOpenerLeavesNoOrder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		readErr error
		exists  bool
	}{
		{"EMFILE", unix.EMFILE, true},
		// Codex on #17749: a procfs mounted hidepid=2 answers ENOENT for a
		// live task the handler may not inspect; the task still exists.
		{"hidden by procfs, alive", unix.ENOENT, true},
		{"ESRCH from /proc, alive", unix.ESRCH, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, p := unnamedOpenerRun(t, tc.readErr, !tc.exists)
			if _, _, ok := h.OpenOrder(); ok {
				t.Fatal("OpenOrder ok after an open whose opener could not be named")
			}
			if r := h.ReadersAfterClose()[p]; r[3] {
				t.Fatalf("pid 3 opened the path before the close-write too, yet is a reader only after it: %v", r)
			}
		})
	}
}

// A thread that is gone when its permission event is read exited while its
// open waited on the handler: the open failed and read nothing, so it leaves
// no open to order and every other order stands. A node pool thread killed
// mid-open as its process exited used to withdraw every order of the run, and
// every read-back of a build-written file lost its digest in some runs only
// (opennextjs on #17488: 806 or 1186 materials across identical runs).
func TestGoneOpenerLeavesTheOrder(t *testing.T) {
	for _, readErr := range []error{unix.ESRCH, unix.ENOENT} {
		t.Run(readErr.Error(), func(t *testing.T) {
			h, p := unnamedOpenerRun(t, readErr, true)
			closed, opens, ok := h.OpenOrder()
			if !ok {
				t.Fatal("OpenOrder not ok: a thread killed mid-open withdrew every order")
			}
			if _, has := closed[p]; !has {
				t.Fatalf("%s lost its order", p)
			}
			if got := opens[p][3]; len(got) != 1 {
				t.Fatalf("pid 3's opens = %v, want its one named open", got)
			}
			if s := h.GetStats(); s.OpenersGone != 1 || s.OpenersUnnamed != 0 {
				t.Fatalf("OpenersGone %d, OpenersUnnamed %d; want 1, 0", s.OpenersGone, s.OpenersUnnamed)
			}
		})
	}
}

// unnamedOpenerRun: thread 31's first open of p cannot be named (readErr), the
// writer (thread 72) writes and closes p, then thread 31 opens p again.
func unnamedOpenerRun(t *testing.T, readErr error, gone bool) (*Handler, string) {
	t.Helper()
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.reportsTID = true
	h.taskGone = func(tid int) bool { return gone && tid == 31 }
	readable := false
	h.readThread = func(tid int) (taskID, error) {
		if tid == 31 && !readable {
			return taskID{}, readErr
		}
		return taskID{tgid: tid / 10, start: uint64(tid)}, nil
	}
	p := filepath.Join(ws, "obj.o")
	if err := os.WriteFile(p, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, p, 31)
	deliverOpenPermBy(t, h, p, 72)
	deliverCloseWrite(t, h, p, 72)
	readable = true
	deliverOpenPermBy(t, h, p, 31)
	return h, p
}

// noSuchTask finds this process and finds no task for a number that cannot
// name one.
func TestNoSuchTask(t *testing.T) {
	if noSuchTask(os.Getpid()) {
		t.Fatal("noSuchTask says this process is gone")
	}
	if !noSuchTask(1 << 30) {
		t.Fatal("noSuchTask found a task numbered 1<<30")
	}
}
