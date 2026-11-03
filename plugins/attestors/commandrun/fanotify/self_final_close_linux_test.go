// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

// A close-write can be reported with cilock's own pid. Reading a tracee's
// /proc/<pid>/fd/<n> (a readlink, an open through it, its fdinfo) takes a
// reference on the tracee's own open file for a moment (fget_task); when the
// tracee closes the file meanwhile, cilock's release is the last one and the
// kernel queues the FAN_CLOSE_WRITE in cilock's name. Dropped as a self
// event, the compiler's object had no recorded close: the merge refused the
// linker's digest of it as one taken while a writer may still write, the born
// ledger credited the read build-written, and the object left the materials
// with no gap (tracebench A/A, c-make under eBPF, 2 runs in 120, both close
// events seen with self=true). The file was closed by its last holder all
// the same: it is marked written, and a read after it reads the final bytes.
func TestACloseWriteInCilocksNameStillMarksTheFileWritten(t *testing.T) {
	ws := t.TempDir()
	h := newCloseWriteHandler(t, ws)
	h.fd = -1
	obj := filepath.Join(ws, "u85.o")
	if err := os.WriteFile(obj, nil, 0o644); err != nil { // the assembler's O_CREAT
		t.Fatal(err)
	}
	deliverOpenPermBy(t, h, obj, 1)
	if err := os.WriteFile(obj, []byte("object code"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverCloseWrite(t, h, obj, os.Getpid()) // the last reference was cilock's
	deliverOpenPermBy(t, h, obj, 2)           // the linker reads it

	if !h.ReadersAfterClose()[obj][2] {
		t.Fatalf("the linker is no reader after the close: ReadersAfterClose %v", h.ReadersAfterClose())
	}
	want := sha256.Sum256([]byte("object code"))
	if got, ok := h.Digests()[obj]; !ok || got != want {
		t.Fatalf("digest %x present=%v, want %x", got, ok, want)
	}
}
