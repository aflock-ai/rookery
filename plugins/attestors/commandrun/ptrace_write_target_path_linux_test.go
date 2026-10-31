// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// A write through a descriptor is named by the descriptor's /proc link, raw
// bytes. It is recorded in sanitizePath's form like every other path, or a
// name that is not UTF-8 reaches the attestation as U+FFFD
// (TestEBPFRecordsNonUTF8PathsInSanitizedForm/fanotify on rocky8, where the
// fanotify tracer runs beside ptrace: `printf x > "$f"` recorded the open's
// write sanitized and the write(2) to fd 1 raw).
func TestPtraceWriteTargetIsRecordedSanitized(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ws-\xff\\cwd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "out-\x01\x02ctl")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var p ptraceContext
	got, ok := p.writeTarget(os.Getpid(), int(f.Fd()))
	if !ok {
		t.Fatalf("writeTarget(%d) refused a regular file", f.Fd())
	}
	if want := sanitizePath([]byte(name)); got != want {
		t.Fatalf("writeTarget = %q, want the recorded form %q", got, want)
	}
}

// A relative name is made absolute against the tracee's cwd, which a /proc
// link reads as raw bytes, while the name itself came from the tracee
// sanitized (readSyscallReg). Joined as they came, a non-UTF-8 cwd reached
// the attestation raw in front of a sanitized name, and a name with an escape
// in it could not be walked or compared with the descriptor at all (rocky8,
// TestEBPFRecordsNonUTF8PathsInSanitizedForm/fanotify: writes, renames,
// deletes and opened files). Resolution runs on the raw bytes; what is
// recorded is the sanitized form of the whole path.
func TestPtraceRelativeNamesUnderANonUTF8CwdAreRecordedSanitized(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "ws-\xff\\cwd")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	// The cwd is read through /proc/<tid>/cwd of this thread, which t.Chdir
	// moves: an earlier test may have left the leader with an fs struct of
	// its own (unshare(CLONE_FS)), and its cwd is then not the one set here
	// (rocky8: the leader was still in the package directory).
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.Chdir(ws)
	for _, rel := range []string{"in-\xff\xfe\xc3\x28nonutf8", "in-a\\b", "in-sp ace"} {
		if err := os.WriteFile(rel, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(rel) //nolint:gosec // test file
		if err != nil {
			t.Fatal(err)
		}
		want := sanitizePath([]byte(filepath.Join(ws, rel)))
		recorded := sanitizePath([]byte(rel)) // as readSyscallReg returns it
		pid := unix.Gettid()
		fdLink := fmt.Sprintf("/proc/%d/fd/%d", pid, f.Fd())
		p := newDigestTestContext(t)
		po := pendingOpen{path: recorded, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}
		if got := p.openName(pid, po, int64(f.Fd()), fdLink); got != want {
			t.Errorf("openName(%q) = %q, want %q", rel, got, want)
		}
		if p.nameRaces != 0 {
			t.Errorf("openName(%q): %d name races, want 0: the raw descriptor link was compared with a sanitized name", rel, p.nameRaces)
		}
		if got, ok := resolveAtPath(pid, unix.AT_FDCWD, recorded, false); !ok || got != want {
			t.Errorf("resolveAtPath(%q) = %q, %v; want %q", rel, got, ok, want)
		}
		if got, ok := lexicalAtPath(pid, unix.AT_FDCWD, recorded, false); !ok || got != want {
			t.Errorf("lexicalAtPath(%q) = %q, %v; want %q", rel, got, ok, want)
		}
		_ = f.Close()
	}
}
