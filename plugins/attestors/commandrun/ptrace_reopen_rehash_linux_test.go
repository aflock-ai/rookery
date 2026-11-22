// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

// #13339 (Adobe F27/F28), design docs/design/planned/trace-material-read-conflicts.md
// section 5: the ptrace tracer skipped hashing a process's second open of a
// path it already had a digest for, so when another process rewrote the file
// between the two opens, the second content left no trace at all. The eBPF
// tracer records that case as a TOCTOU-mutation event.

package commandrun

import (
	"crypto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

// The reader is a shell, single-threaded, not this Go test binary. The binary
// is linked with cgo, and each thread the runtime starts makes glibc set up a
// malloc arena, which opens and closes /sys/devices/system/cpu/online on that
// thread (get_nprocs). While that close is in flight the descriptor number it
// frees is the next open's, and the tracer, which cannot tell whose file the
// number then names, records no name for the open (openName: a churned
// descriptor). The first read then has no digest and the test fails, though
// the tracer was right: with a sibling held in a lingering close the Go
// reader failed 15 runs of 15 (2026-11-22). A shell has no sibling sharing
// its descriptor table.
func TestPtraceRehashesAReopenedFileThatChanged(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	src := filepath.Join(dir, "HealthServlet.java")
	if err := os.WriteFile(src, []byte("clean"), 0o600); err != nil {
		t.Fatal(err)
	}
	swapped := filepath.Join(t.TempDir(), "swapped")
	if err := os.WriteFile(swapped, []byte("swapped, and longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Read it, have another process (cp) rewrite it with different bytes,
	// then read it again, so the reader never writes the file itself. The
	// reads are builtins, in the shell's own process; neither file ends in a
	// newline, so read's status is not checked, what it read is.
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", `read -r a < "$1"; cp "$2" "$1" || exit 3; read -r b < "$1"; [ "$a" = clean ] && [ "$b" = 'swapped, and longer' ]`, "sh", src, swapped})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	realSrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		t.Fatal(err)
	}
	p := findProgram(rc, "sh")
	if p == nil {
		t.Fatalf("no record for %s", sh)
	}
	if p.OpenedFiles[realSrc] == nil {
		t.Fatalf("first read of %s has no digest", realSrc)
	}
	for _, ev := range p.SyscallEvents {
		if strings.Contains(ev.Detail, "TOCTOU-mutation") && strings.Contains(ev.Detail, realSrc) {
			return
		}
	}
	t.Errorf("a re-read of %s after another process rewrote it left no trace; syscallEvents = %+v", realSrc, p.SyscallEvents)
}

// The short-circuit still holds for an unchanged file: re-opening it must
// not record a mutation.
func TestPtraceReopenOfAnUnchangedFileIsNotAMutation(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", "read a < in.txt; read b < in.txt; true"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	for i := range rc.Processes {
		for _, ev := range rc.Processes[i].SyscallEvents {
			if strings.Contains(ev.Detail, "TOCTOU-mutation") {
				t.Errorf("unchanged re-open recorded as a mutation: %+v", ev)
			}
		}
	}
}

// The identity a digest is cached under must be the one the hash bracket
// validated, not a stat taken after the hash returned. A write landing
// between the end of the hash and that later stat used to be cached as the
// digest's identity: the re-open then matched it, skipped the rehash, and
// the changed content left no trace (Codex review, round 1 of this fix).
func TestPtraceReopenAfterAWriteBehindTheHashIsRehashed(t *testing.T) {
	p := newDigestTestContext(t)
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("clean"), 0o600); err != nil {
		t.Fatal(err)
	}
	mutated := false
	p.testAfterHashedRead = func() {
		p.testAfterHashedRead = nil
		// Longer, so the identity moves on size even within one ctime tick.
		if err := os.WriteFile(path, []byte("written behind the hash"), 0o600); err != nil {
			t.Errorf("mutate: %v", err)
			return
		}
		mutated = true
	}
	pid := os.Getpid()
	for i := 0; i < 2; i++ {
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		p.recordOpenAt(pid, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fd))
		_ = unix.Close(fd)
	}
	if !mutated {
		t.Fatal("the file was never written behind the hash, so this run did not stage the case")
	}
	proc := p.getProcInfo(pid)
	if got, want := firstHex(proc.OpenedFiles[path]), sha256Hex(t, []byte("clean")); got != want {
		t.Errorf("first digest %q, want %s (the bytes the first open hashed)", got, want)
	}
	for _, ev := range proc.SyscallEvents {
		if strings.Contains(ev.Detail, "TOCTOU-mutation") && strings.Contains(ev.Detail, path) {
			return
		}
	}
	t.Errorf("a re-open after a write behind the hash left no trace; syscallEvents = %+v", proc.SyscallEvents)
}

// The same race on the re-open path: the identity cached after a rehash
// must be the one that rehash validated. Otherwise a write behind the
// second hash is cached as the identity of the second digest, and a third
// open skips the file although its content changed again.
func TestPtraceRehashCachesTheIdentityItValidated(t *testing.T) {
	p := newDigestTestContext(t)
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	open := func(i int) {
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		p.recordOpenAt(pid, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fd))
		_ = unix.Close(fd)
	}
	open(0)
	// Change the file so the second open rehashes, and write again behind
	// that rehash.
	if err := os.WriteFile(path, []byte("two, longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	mutated := false
	p.testAfterHashedRead = func() {
		p.testAfterHashedRead = nil
		if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
			t.Errorf("mutate: %v", err)
			return
		}
		mutated = true
	}
	open(1)
	if !mutated {
		t.Fatal("the file was never written behind the rehash, so this run did not stage the case")
	}
	// The file now holds bytes no hash read, so its current identity must
	// not be the one cached: a third open has to rehash rather than skip.
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cur, ok := identityFromInfo(st)
	if !ok {
		t.Fatal("no identity for the test file")
	}
	if was, known := p.digestIdentity[p.getProcInfo(pid)][path]; known && cur == was {
		t.Errorf("cached identity %+v is that of bytes written after the rehash, so a third open would skip them", was)
	}
}

// A re-open whose rehash fails must leave a trace. The file changed between
// the opens, so the rehash runs; a second write during that hash makes the
// bracket refuse the digest. Returning silently there kept the first digest
// with nothing to say the second read was of other, unknown bytes (Codex
// review, round 2 of this fix).
func TestPtraceReopenWhoseRehashFailsIsRecorded(t *testing.T) {
	p := newDigestTestContext(t)
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	open := func(i int) {
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		p.recordOpenAt(pid, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: unix.O_RDONLY}, int64(fd))
		_ = unix.Close(fd)
	}
	open(0)
	if err := os.WriteFile(path, []byte("two, longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	mutated := false
	p.testDuringHashedRead = func() {
		p.testDuringHashedRead = nil
		// Longer again, so the bracket sees the size move.
		if err := os.WriteFile(path, []byte("three, longer still"), 0o600); err != nil {
			t.Errorf("mutate: %v", err)
			return
		}
		mutated = true
	}
	open(1)
	if !mutated {
		t.Fatal("the file was never written during the rehash, so this run did not stage the case")
	}
	proc := p.getProcInfo(pid)
	if got, want := firstHex(proc.OpenedFiles[path]), sha256Hex(t, []byte("one")); got != want {
		t.Errorf("first digest %q, want %s (kept, as for a mutation)", got, want)
	}
	for _, ev := range proc.SyscallEvents {
		if strings.Contains(ev.Detail, "TOCTOU-suspect") && strings.Contains(ev.Detail, path) {
			return
		}
	}
	t.Errorf("a changed re-open whose rehash failed left no trace; syscallEvents = %+v", proc.SyscallEvents)
}

// An open that reads nothing is not a second read. A process that reads a
// file and then opens it to rewrite it (O_WRONLY|O_TRUNC) changed the file
// itself; hashing that open called the update a mutation of what was read
// (Codex review, round 3 of this fix). Every access mode without a read is
// checked: the first digest stands and no conflict is recorded.
func TestPtraceReopenThatReadsNothingIsNotAMutation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags int
		write bool
	}{
		{"O_WRONLY|O_TRUNC", unix.O_WRONLY | unix.O_TRUNC, true},
		{"O_WRONLY|O_APPEND", unix.O_WRONLY | unix.O_APPEND, true},
		{"O_PATH", unix.O_PATH, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newDigestTestContext(t)
			path := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(path, []byte("read first"), 0o600); err != nil {
				t.Fatal(err)
			}
			pid := os.Getpid()
			open := func(flags int) {
				fd, err := unix.Open(path, flags, 0)
				if err != nil {
					t.Fatalf("open %#x: %v", flags, err)
				}
				if flags&unix.O_ACCMODE == unix.O_WRONLY {
					if _, err := unix.Write(fd, []byte("rewritten, and longer")); err != nil {
						t.Fatal(err)
					}
				}
				p.recordOpenAt(pid, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: flags}, int64(fd))
				_ = unix.Close(fd)
			}
			open(unix.O_RDONLY)
			if tc.flags&unix.O_PATH != 0 {
				// The file changes under the process, so a recheck would see it.
				if err := os.WriteFile(path, []byte("changed by someone else"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			open(tc.flags)
			proc := p.getProcInfo(pid)
			if got, want := firstHex(proc.OpenedFiles[path]), sha256Hex(t, []byte("read first")); got != want {
				t.Errorf("digest %q, want the first read's %s", got, want)
			}
			for _, ev := range proc.SyscallEvents {
				if strings.Contains(ev.Detail, "TOCTOU") {
					t.Errorf("an open that read nothing recorded a read conflict: %+v", ev)
				}
			}
			wrote := false
			if proc.FileOps != nil {
				for _, w := range proc.FileOps.Writes {
					wrote = wrote || w.Path == path
				}
			}
			if wrote != tc.write {
				t.Errorf("write recorded = %v, want %v", wrote, tc.write)
			}
		})
	}
}

// Two opens of one path whose hashes run concurrently (parked hashing,
// tracing_park_linux.go) are the same two reads recheckReopen compares in
// sequence. The record keeps the earliest open's digest, but the later read
// of other bytes must not vanish with it, whichever hash finishes first; and
// a later open that could not be hashed while the earlier digest stands is
// an unverifiable read.
func TestPtraceConcurrentOpensThatDisagreeAreRecorded(t *testing.T) {
	path := "/concurrent/f"
	first, second := []byte("first read"), []byte("second read, other bytes")
	digest := func(b []byte) openResult {
		return openResult{d: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: sha256Hex(t, b)}, ok: true}
	}
	conflicts := func(proc *ProcessInfo, kind string) int {
		n := 0
		for _, ev := range proc.SyscallEvents {
			if strings.Contains(ev.Detail, kind) && strings.Contains(ev.Detail, path) {
				n++
			}
		}
		return n
	}
	for _, tc := range []struct {
		name  string
		order []uint64 // which open's hash finishes first
	}{
		{"earlier finishes first", []uint64{1, 2}},
		{"later finishes first", []uint64{2, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newDigestTestContext(t)
			proc := p.getProcInfo(os.Getpid())
			results := map[uint64]openResult{1: digest(first), 2: digest(second)}
			for _, seq := range tc.order {
				p.finishOpen(proc, path, seq, results[seq])
			}
			if got, want := firstHex(proc.OpenedFiles[path]), sha256Hex(t, first); got != want {
				t.Errorf("digest %q, want the earliest open's %s", got, want)
			}
			if n := conflicts(proc, "TOCTOU-mutation"); n != 1 {
				t.Errorf("%d TOCTOU-mutation events, want 1; syscallEvents = %+v", n, proc.SyscallEvents)
			}
		})
	}
	t.Run("same bytes are no conflict", func(t *testing.T) {
		p := newDigestTestContext(t)
		proc := p.getProcInfo(os.Getpid())
		p.finishOpen(proc, path, 2, digest(first))
		p.finishOpen(proc, path, 1, digest(first))
		if len(proc.SyscallEvents) != 0 {
			t.Errorf("identical concurrent reads recorded %+v", proc.SyscallEvents)
		}
	})
	t.Run("later open unhashed after a digest", func(t *testing.T) {
		p := newDigestTestContext(t)
		proc := p.getProcInfo(os.Getpid())
		p.finishOpen(proc, path, 1, digest(first))
		p.finishOpen(proc, path, 2, openResult{err: errNotRegularFile})
		if n := conflicts(proc, "TOCTOU-suspect"); n != 1 {
			t.Errorf("%d TOCTOU-suspect events, want 1; syscallEvents = %+v", n, proc.SyscallEvents)
		}
		if got, want := firstHex(proc.OpenedFiles[path]), sha256Hex(t, first); got != want {
			t.Errorf("digest %q, want %s kept", got, want)
		}
	})
	t.Run("later open unhashed, finishing before the earlier digest", func(t *testing.T) {
		p := newDigestTestContext(t)
		proc := p.getProcInfo(os.Getpid())
		p.finishOpen(proc, path, 2, openResult{err: errNotRegularFile})
		if len(proc.SyscallEvents) != 0 {
			t.Fatalf("reported before the earlier open's hash finished: %+v", proc.SyscallEvents)
		}
		p.finishOpen(proc, path, 1, digest(first))
		if n := conflicts(proc, "TOCTOU-suspect"); n != 1 {
			t.Errorf("%d TOCTOU-suspect events, want 1; syscallEvents = %+v", n, proc.SyscallEvents)
		}
		if got, want := firstHex(proc.OpenedFiles[path]), sha256Hex(t, first); got != want {
			t.Errorf("digest %q, want %s", got, want)
		}
	})
	t.Run("unhashed open between two digests, earliest finishing last", func(t *testing.T) {
		p := newDigestTestContext(t)
		proc := p.getProcInfo(os.Getpid())
		p.finishOpen(proc, path, 3, digest(first))
		p.finishOpen(proc, path, 2, openResult{err: errNotRegularFile})
		p.finishOpen(proc, path, 1, digest(first))
		if n := conflicts(proc, "TOCTOU-suspect"); n != 1 {
			t.Errorf("%d TOCTOU-suspect events, want 1; syscallEvents = %+v", n, proc.SyscallEvents)
		}
	})
	t.Run("earlier open unhashed before a digest", func(t *testing.T) {
		// The sequential case too: an open with no digest is followed by
		// one that reads the file, and records what it read, no conflict.
		p := newDigestTestContext(t)
		proc := p.getProcInfo(os.Getpid())
		p.finishOpen(proc, path, 2, digest(first))
		p.finishOpen(proc, path, 1, openResult{err: errNotRegularFile})
		if len(proc.SyscallEvents) != 0 {
			t.Errorf("recorded %+v", proc.SyscallEvents)
		}
	})
}
