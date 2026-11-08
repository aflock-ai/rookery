// jade:ring local
// Copyright 2026 The Witness Contributors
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

	"golang.org/x/sys/unix"
)

// #14942: a traced `cp` recorded 1,303 copies with sha256("") because
// FAN_OPEN_PERM hashes an O_CREAT output before the first byte is written.
// An open-time digest of a file the build later writes describes content
// that is gone (or never existed), so Digests() must never return one.
//
// These drive handleOne directly, as fanotify_final_digest_linux_test.go
// does. h.fd is -1 so the permission response goes nowhere.

func deliverOpenPerm(t *testing.T, h *Handler, path string) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	h.handleOne(&unix.FanotifyEventMetadata{Mask: unix.FAN_OPEN_PERM, Fd: int32(fd), Pid: 1})
}

func newWrittenTestHandler(t *testing.T, root string) *Handler {
	t.Helper()
	h := newCloseWriteHandler(t, root)
	h.fd = -1
	// The tests' thread numbers are made up, so kill(2) on the host would
	// answer for whatever task holds the number there: as root on a fresh VM
	// a made-up tid is usually free (gone), unprivileged on a busy host it is
	// usually some other user's (alive). Every made-up opener is alive unless
	// the test says otherwise (unnamedOpenerRun, TestGoneOpenerLeavesTheOrder).
	h.taskGone = func(int) bool { return false }
	return h
}

var emptyDigest = sha256.Sum256(nil)

func TestWrittenOpen_CreatedOutputDigestIsNeverReported(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inScope bool
	}{{"in workspace", true}, {"outside workspace", false}} {
		t.Run(tc.name, func(t *testing.T) {
			ws, other := t.TempDir(), t.TempDir()
			dir := other
			if tc.inScope {
				dir = ws
			}
			h := newWrittenTestHandler(t, ws)
			out := filepath.Join(dir, "copy.bin")
			if err := os.WriteFile(out, nil, 0o644); err != nil { // O_CREAT: empty at open
				t.Fatal(err)
			}
			deliverOpenPerm(t, h, out)
			if got, ok := h.Digests()[out]; !ok || got != emptyDigest {
				t.Fatalf("precondition: open-perm did not hash the empty file (ok=%v)", ok)
			}
			if err := os.WriteFile(out, []byte("the copied bytes"), 0o644); err != nil {
				t.Fatal(err)
			}
			deliverCloseWrite(t, h, out, 1)

			if d, ok := h.Digests()[out]; ok {
				t.Fatalf("written file reported with open-time digest %x (empty=%v); it must be unobserved", d, d == emptyDigest)
			}
			if h.HasDigest(out) {
				t.Fatal("HasDigest still claims an open-time digest for a written file")
			}
			want := sha256.Sum256([]byte("the copied bytes"))
			if tc.inScope {
				if got := h.CloseWriteDigests()[out]; got != want {
					t.Fatalf("product digest = %x, want the written content %x", got, want)
				}
			}
		})
	}
}

// Attacker: once the build has written a file, a later open's hash is the
// content before a further write, so it is never kept either. Here the
// second write's close-write is lost (queue overflow, killed writer).
func TestWrittenOpen_LaterWriteNeverCarriesThePreWriteDigest(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	out := filepath.Join(ws, "artifact")
	if err := os.WriteFile(out, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, out)
	deliverCloseWrite(t, h, out, 1)

	deliverOpenPerm(t, h, out) // reopen for append: hashes "v1"
	pre := sha256.Sum256([]byte("v1"))
	if err := os.WriteFile(out, []byte("v1v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	for p, d := range h.Digests() {
		if d == pre || p == out {
			t.Fatalf("Digests()[%s] = %x carries the pre-write content of a written file", p, d)
		}
	}
}

// Over the cap the handler can no longer remember which paths were written,
// so it must stop trusting open-time digests rather than let a written path's
// pre-write hash back in (the attacker case above, with the set full).
func TestWrittenOpen_OverCapNeverReadmitsAPreWriteDigest(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	h.MaxDigests = 1
	first, second := filepath.Join(ws, "first"), filepath.Join(ws, "second")
	for _, p := range []string{first, second} {
		if err := os.WriteFile(p, []byte("v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		deliverCloseWrite(t, h, p, 1) // the second one overflows the written set
	}
	deliverOpenPerm(t, h, second) // reopen for append: hashes "v1"
	if err := os.WriteFile(second, []byte("v1v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, ok := h.Digests()[second]; ok {
		t.Fatalf("over the cap, written file reported with its pre-write digest %x", d)
	}
	// A remembered written path reopened after its close-write read its
	// written content, so that digest may stand, but only while the file
	// still holds it: here the reopen appends and its close-write is lost.
	deliverOpenPerm(t, h, first)
	if err := os.WriteFile(first, []byte("v1v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, ok := h.Digests()[first]; ok {
		t.Fatalf("a remembered written path kept the digest %x of content it no longer holds", d)
	}
}

// Control: a file the build only reads keeps its open-time digest, including
// a genuinely empty one. The fix must not blind materials.
func TestWrittenOpen_ReadOnlyFileKeepsItsDigest(t *testing.T) {
	ws := t.TempDir()
	h := newWrittenTestHandler(t, ws)
	in := filepath.Join(ws, "empty-input")
	if err := os.WriteFile(in, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	deliverOpenPerm(t, h, in)
	if got, ok := h.Digests()[in]; !ok || got != emptyDigest {
		t.Fatalf("read-only empty input lost its digest (ok=%v)", ok)
	}
}
