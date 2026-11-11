// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The fence is the events read plus the events still queued, in whole
// 24-byte events. Anything else (a partial event, an event the read sequence
// skipped, a queue that cannot be read) answers no fence: the ptrace close
// record then takes every close of a freed number as unread. A pipe stands in
// for the group fd: FIONREAD reads both the same way.
func TestQueuedThroughCountsReadAndQueuedEvents(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	h := &Handler{fd: fds[0]}
	h.seq.Store(5)
	if f, ok := h.QueuedThrough(); !ok || f != 5 {
		t.Fatalf("empty queue: fence %d ok %v, want 5", f, ok)
	}
	if _, err := unix.Write(fds[1], make([]byte, 2*fanotifyEventSize)); err != nil {
		t.Fatal(err)
	}
	if f, ok := h.QueuedThrough(); !ok || f != 7 {
		t.Fatalf("two queued: fence %d ok %v, want 7", f, ok)
	}
	if _, err := unix.Write(fds[1], []byte{0}); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.QueuedThrough(); ok {
		t.Fatal("a partial event answered a fence")
	}
	if _, err := unix.Read(fds[0], make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	h.seqBroken.Store(true)
	if _, ok := h.QueuedThrough(); ok {
		t.Fatal("a broken read sequence answered a fence")
	}
	h.seqBroken.Store(false)
	h.fd = -1
	if _, ok := h.QueuedThrough(); ok {
		t.Fatal("an unreadable queue answered a fence")
	}
}

// A read reserves its events' sequence before anything else can see the
// queue, so the sequence counts every event the kernel has handed over. An
// event of another length breaks it: the sequence no longer counts the queue
// event for event.
func TestAReadReservesItsEventsSequence(t *testing.T) {
	two := make([]byte, 2*fanotifyEventSize)
	for i := 0; i < 2; i++ {
		two[i*fanotifyEventSize] = fanotifyEventSize
	}
	h := &Handler{readFn: func(_ int, buf []byte) (int, error) { return copy(buf, two), nil }}
	h.seq.Store(10)
	if _, err := h.read(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	if h.batchBase != 10 || h.seq.Load() != 12 || h.seqBroken.Load() {
		t.Fatalf("base %d seq %d broken %v, want 10, 12, false", h.batchBase, h.seq.Load(), h.seqBroken.Load())
	}
	work := make(chan queuedEvent, 2)
	for i := 0; i < 2; i++ {
		for j := 16; j < 20; j++ {
			two[i*fanotifyEventSize+j] = 0xff // fd -1
		}
	}
	h.processBatchToWorkers(two, work)
	if a, b := (<-work).seq, (<-work).seq; a != 11 || b != 12 {
		t.Fatalf("events got sequence %d and %d, want 11 and 12", a, b)
	}
	odd := make([]byte, fanotifyEventSize+8)
	odd[0] = byte(len(odd)) // event_len 32: an info record the group never asks for
	h.countEvents(odd)
	if !h.seqBroken.Load() {
		t.Fatal("a 32-byte event left the read sequence trusted")
	}
}

// The fence never falls between a read and its reservation: a QueuedThrough
// made while a read is in flight waits for it, and counts what it took. A
// fence taken in that gap would sit below events already off the queue, and
// a previous holder's close could pass a birth fence (Codex, #17021 round 5).
func TestTheFenceWaitsForARead(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	ev := make([]byte, fanotifyEventSize)
	ev[0] = fanotifyEventSize
	inRead, release := make(chan struct{}), make(chan struct{})
	h := &Handler{fd: fds[0], readFn: func(_ int, buf []byte) (int, error) {
		close(inRead)
		<-release
		return copy(buf, ev), nil
	}}
	go func() { _, _ = h.read(make([]byte, 4096)) }()
	<-inRead
	fence := make(chan uint64)
	go func() {
		f, _ := h.QueuedThrough()
		fence <- f
	}()
	select {
	case f := <-fence:
		t.Fatalf("the fence was read (%d) while a read was in flight", f)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if f := <-fence; f != 1 {
		t.Fatalf("fence %d after the read took one event, want 1", f)
	}
}

// The fence a reaping wait reads waits for the reader to empty the queue, and
// is then the events read; queued events it could not wait for stay above it.
func TestReadThroughWaitsForTheQueueToEmpty(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	h := &Handler{fd: fds[0]}
	h.seq.Store(5)
	if f, drained, ok := h.ReadThrough(0); !ok || !drained || f != 5 {
		t.Fatalf("empty queue: %d %v %v, want 5 drained", f, drained, ok)
	}
	if _, err := unix.Write(fds[1], make([]byte, fanotifyEventSize)); err != nil {
		t.Fatal(err)
	}
	if f, drained, ok := h.ReadThrough(time.Millisecond); !ok || drained || f != 5 {
		t.Fatalf("one queued and unread: %d %v %v, want 5 not drained", f, drained, ok)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = unix.Read(fds[0], make([]byte, fanotifyEventSize))
		h.seq.Store(6)
	}()
	if f, drained, ok := h.ReadThrough(time.Second); !ok || !drained || f < 5 {
		t.Fatalf("read while waiting: %d %v %v, want drained", f, drained, ok)
	}
}

// The kernel removes a queued permission event whose task is killed, without
// read(2) ever returning it. FIONREAD counted it, so a fence that adds the
// queue (QueuedThrough) is then above the next event's sequence, and a later
// holder of a freed pid could pass it. ReadThrough is never above the next
// event. Needs CAP_SYS_ADMIN for a permission group; without it the test says
// so and checks nothing.
func TestACancelledPermissionEventCannotLiftTheFreeFence(t *testing.T) {
	fan, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY)
	if errors.Is(err, unix.EPERM) {
		// Only a missing capability passes (the kernel matrix counts a t.Skip as a gap); any other error is a fault.
		t.Logf("no permission group here (%v): the cancellation cannot be played", err)
		return
	}
	if err != nil {
		t.Fatalf("FanotifyInit: %v", err)
	}
	defer unix.Close(fan)
	target := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.FanotifyMark(fan, unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, unix.AT_FDCWD, target); err != nil {
		t.Fatal(err)
	}
	queued := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if n, err := unix.IoctlGetInt(fan, unix.TIOCINQ); err == nil && n == want*fanotifyEventSize {
				return
			}
		}
		t.Fatalf("the queue never held %d event(s)", want)
	}
	h := &Handler{fd: fan}
	first := exec.Command("cat", target)
	if err := startArmed(first); err != nil {
		t.Fatal(err)
	}
	queued(1)
	upper, _ := h.QueuedThrough()
	lower, drained, ok := h.ReadThrough(time.Millisecond)
	if !ok || drained {
		t.Fatalf("ReadThrough with one unread event: ok %v drained %v", ok, drained)
	}
	_ = first.Process.Kill()
	_ = first.Wait()
	queued(0) // cancelled without a read
	second := exec.Command("cat", target)
	if err := startArmed(second); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Process.Kill(); _ = second.Wait() }()
	queued(1)
	buf := make([]byte, 4096)
	if _, err := h.read(buf); err != nil {
		t.Fatal(err)
	}
	next := h.batchBase + 1
	fd := int32(binary.LittleEndian.Uint32(buf[16:]))
	r := unix.FanotifyResponse{Fd: fd, Response: unix.FAN_ALLOW}
	_, _ = unix.Write(fan, (*[unsafe.Sizeof(r)]byte)(unsafe.Pointer(&r))[:])
	_ = unix.Close(int(fd))
	if next > upper {
		t.Logf("the queue fence %d stayed below the next event %d here", upper, next)
	}
	if next <= lower {
		t.Fatalf("the event after a cancelled one got sequence %d, at or below the free fence %d", next, lower)
	}
}
