// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"context"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// Without FAN_REPORT_FD_ERROR, a read the kernel cannot make an fd for
// fails EMFILE and the event is gone: a permission event denied, or a
// close-write dropped (fanotify_read). The reader cannot tell which, so a
// lost close-write must mark the run's close-writes unrecorded, or harvest
// trusts a digest taken before the write it never saw. Both read paths:
// the poll loop and the drain at cancel.
func TestFdExhaustionMarksCloseWritesUnrecorded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		emfileAt int32 // the read call that fails EMFILE
	}{
		{"poll loop", 1},
		{"drain after cancel", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p [2]int
			if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = unix.Close(p[0]), unix.Close(p[1]) }()
			// The group fd stays readable, so every poll says an event waits.
			if _, err := unix.Write(p[1], []byte{1}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h := newCloseWriteHandler(t, t.TempDir())
			h.fd = p[0]
			var calls atomic.Int32
			h.readFn = func(int, []byte) (int, error) {
				n := calls.Add(1)
				switch {
				case n == tc.emfileAt:
					return 0, unix.EMFILE
				case n == 1 || n == 2:
					cancel() // end the loop; the drain reads once more
					return 0, unix.EAGAIN
				}
				return 0, unix.EAGAIN
			}
			if err := h.Run(ctx); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if calls.Load() < tc.emfileAt {
				t.Fatalf("the reader made %d reads, never the one that failed EMFILE", calls.Load())
			}
			if !h.closeUnrecorded.Load() {
				t.Fatalf("a read lost to fd exhaustion left close-writes marked recorded: harvest would trust a stale digest")
			}
			if got := h.GetStats().KernelDenials; got != 1 {
				t.Fatalf("KernelDenials = %d, want 1", got)
			}
		})
	}
}
