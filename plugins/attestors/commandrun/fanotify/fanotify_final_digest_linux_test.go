// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package fanotify

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests drive handleOne directly with FAN_CLOSE_WRITE notifications
// built from an ordinary read-only fd, which is what the kernel attaches to
// the event. A close-write is a notification, so nothing is written back to
// a fanotify fd and no privilege or kernel mark is needed. The race #12244
// saw on a real kernel (the writer exits before its last close-write is
// processed) is staged deterministically: the writer is reaped before the
// event is handed to the handler.

// v1 is the eight-byte archive header an archiver writes and closes first;
// v2 is the finished archive.
var (
	finalDigestV1 = []byte("!<arch>\n")
	finalDigestV2 = append([]byte("!<arch>\n"), make([]byte, 4096)...)
)

func newCloseWriteHandler(t *testing.T, root string) *Handler {
	t.Helper()
	return &Handler{
		digests:           make(map[string][32]byte),
		closeWriteDigests: make(map[string][32]byte),
		ignoredInodes:     make(map[inodeKey]ignoreMark),
		workspaceRoot:     root,
		hashFn:            hashFD,
		selfPID:           os.Getpid(),
	}
}

// deliverCloseWrite hands the handler a close-write for path as if pid had
// just closed it. handleOne owns (and closes) the fd.
func deliverCloseWrite(t *testing.T, h *Handler, path string, pid int) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	h.handleOne(&unix.FanotifyEventMetadata{Mask: unix.FAN_CLOSE_WRITE, Fd: int32(fd), Pid: int32(pid)})
}

// startGroupLeader starts a process-group leader and scopes the handler to
// its group, as runCmd does for the wrapped build.
func startGroupLeader(t *testing.T, h *Handler) *exec.Cmd {
	t.Helper()
	leader := exec.Command("/bin/sleep", "600")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(leader); err != nil {
		t.Fatalf("start group leader: %v", err)
	}
	t.Cleanup(func() {
		_ = leader.Process.Kill()
		_ = leader.Wait()
	})
	h.SetBuildPgid(leader.Process.Pid)
	return leader
}

// startAdmittedGroupLeader is startGroupLeader for a test that needs the gate
// to admit the leader's own live close-writes. The leader is not traced, so
// without pidfd_open the gate cannot tie it to the build and fails closed
// (#15879); such a test skips there.
func startAdmittedGroupLeader(t *testing.T, h *Handler) *exec.Cmd {
	t.Helper()
	skipWithoutPidfd(t)
	return startGroupLeader(t, h)
}

// reap kills and waits for cmd, then confirms its pid no longer resolves,
// which is the state an exited writer's final event is processed in.
func reap(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	pid := cmd.Process.Pid
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if _, err := unix.Getpgid(pid); !errors.Is(err, unix.ESRCH) {
		t.Skipf("pid %d still resolves after reap (%v); cannot stage an exited writer", pid, err)
	}
	return pid
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// assertNotStale fails if the harvested close-write digest for path is the
// earlier version's. The only acceptable answers are the final bytes' digest
// or no event-time digest at all (the path is then hashed at attestation).
func assertNotStale(t *testing.T, h *Handler, path string, earlier, final []byte) {
	t.Helper()
	got, ok := h.CloseWriteDigests()[path]
	if !ok {
		return
	}
	if got == sha256.Sum256(earlier) {
		t.Fatalf("close-write digest for %s is the earlier version's; the file now holds different bytes", path)
	}
	if got != sha256.Sum256(final) {
		t.Fatalf("close-write digest for %s is %x, neither version", path, got)
	}
}

func assertUnresolved(t *testing.T, h *Handler, path string) {
	t.Helper()
	if _, unresolved := h.FinalCloseWriteDigests(); !unresolved[path] {
		t.Fatalf("%s is not reported unresolved; its final bytes would not be hashed", path)
	}
}

// The writer closed v1, wrote v2 and exited; its final close-write is read
// after it was reaped, so its process group cannot be proven and the event
// is skipped. The v1 digest must not survive as the final one.
func TestCloseWrite_ExitedWriterFinalEventDoesNotLeaveEarlierDigest(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	writer := startAdmittedGroupLeader(t, h)
	p := filepath.Join(root, "lib.a")

	writeFile(t, p, finalDigestV1)
	deliverCloseWrite(t, h, p, writer.Process.Pid)
	if got := h.CloseWriteDigests()[p]; got != sha256.Sum256(finalDigestV1) {
		t.Fatalf("first close-write not captured: %x", got)
	}

	writeFile(t, p, finalDigestV2)
	deliverCloseWrite(t, h, p, reap(t, writer))

	assertNotStale(t, h, p, finalDigestV1, finalDigestV2)
	assertUnresolved(t, h, p)
}

// The final close-write never reaches the handler (lost in the kernel queue
// at stop, or overflowed).
func TestCloseWrite_FileChangedAfterLastHashIsNotReportedStale(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	p := filepath.Join(root, "lib.a")

	writeFile(t, p, finalDigestV1)
	deliverCloseWrite(t, h, p, leader.Process.Pid)
	writeFile(t, p, finalDigestV2)

	assertNotStale(t, h, p, finalDigestV1, finalDigestV2)
	assertUnresolved(t, h, p)
}

// A same-size rewrite whose mtime ends where it started: what a filesystem
// with coarse timestamps can produce within one tick. No stat field the
// rewrite leaves alone may vouch for the earlier digest.
func TestCloseWrite_SameSizeRewriteIsNotReportedStale(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	p := filepath.Join(root, "lib.a")
	first := bytes.Repeat([]byte("a"), 64)
	second := bytes.Repeat([]byte("b"), 64)

	writeFile(t, p, first)
	deliverCloseWrite(t, h, p, leader.Process.Pid)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p, second)
	if err := os.Chtimes(p, time.Time{}, st.ModTime()); err != nil {
		t.Fatal(err)
	}

	assertNotStale(t, h, p, first, second)
	assertUnresolved(t, h, p)
}

// Control: a file untouched since its close-write keeps its event-time
// digest. Without this, a harvest that withheld every digest would pass the
// tests above and throw away the kernel-synchronous evidence.
func TestCloseWrite_UnchangedFileKeepsItsDigest(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	p := filepath.Join(root, "lib.a")

	writeFile(t, p, finalDigestV2)
	deliverCloseWrite(t, h, p, leader.Process.Pid)

	d, unresolved := h.FinalCloseWriteDigests()
	if d[p] != sha256.Sum256(finalDigestV2) || unresolved[p] {
		t.Fatalf("unchanged file lost its digest: digest=%x unresolved=%v", d[p], unresolved[p])
	}
}

// While the fanotify fd is open, re-reading a file would raise a permission
// event nobody answers, so nothing may be confirmed.
func TestCloseWrite_LiveHandlerConfirmsNothing(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	leader := startAdmittedGroupLeader(t, h)
	p := filepath.Join(root, "lib.a")
	writeFile(t, p, finalDigestV2)
	deliverCloseWrite(t, h, p, leader.Process.Pid)

	stand, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(stand) })
	h.fd = stand

	d, unresolved := h.FinalCloseWriteDigests()
	if _, ok := d[p]; ok || !unresolved[p] {
		t.Fatalf("live handler confirmed a digest: ok=%v unresolved=%v", ok, unresolved[p])
	}
}

// Senders whose group cannot be proven add nothing on a path the build never
// wrote: a live foreign writer, and an exited one whose pid number may since
// have been reused. The scope gate is not widened.
func TestCloseWrite_UnprovenSenderAddsNoProduct(t *testing.T) {
	root := t.TempDir()
	h := newCloseWriteHandler(t, root)
	startGroupLeader(t, h)

	foreign := exec.Command("/bin/sleep", "600")
	if err := startArmed(foreign); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = foreign.Process.Kill(); _ = foreign.Wait() })
	live := filepath.Join(root, "live.txt")
	writeFile(t, live, finalDigestV1)
	deliverCloseWrite(t, h, live, foreign.Process.Pid)

	gone := exec.Command("/bin/true")
	if err := startArmed(gone); err != nil {
		t.Fatalf("start: %v", err)
	}
	exited := filepath.Join(root, "exited.txt")
	writeFile(t, exited, finalDigestV1)
	deliverCloseWrite(t, h, exited, reap(t, gone))

	d, unresolved := h.FinalCloseWriteDigests()
	for _, p := range []string{live, exited} {
		if _, ok := d[p]; ok || unresolved[p] {
			t.Fatalf("%s became a product from an unproven sender", p)
		}
	}
	if got := h.GetStats().ForeignSkips; got != 2 {
		t.Fatalf("ForeignSkips = %d, want 2", got)
	}
}
