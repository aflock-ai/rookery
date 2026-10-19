// Copyright 2026 TestifySec, Inc.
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

// jade:ring local

//go:build linux || darwin

package mcptools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// snapDirs returns a snapshotter for a daemon that is not the test's uid
// (the test calls as its own), and a caller-side and a call directory with
// every symlink in their own path resolved (macOS's /var is one), so a test
// path holds only the links the test plants.
func snapDirs(t *testing.T) (s *snapshotter, src, call string) {
	t.Helper()
	s = &snapshotter{maxBytes: maxSnapshotBytes, daemonUID: -1, timeout: snapshotTimeout, slots: make(chan struct{}, maxPendingSnapshots)}
	for _, p := range []*string{&src, &call} {
		d, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		*p = d
	}
	return s, src, call
}

// callerUID is the uid the tests call as: their own, or nobody's when they
// run as root (CI does), because the daemon refuses a root caller and a test
// calling as root would see every case refused for that reason alone.
func callerUID() int {
	if uid := os.Getuid(); uid != 0 {
		return uid
	}
	return 65534
}

func me() Caller { return caller(strconv.Itoa(callerUID())) }

// write creates a file the calling uid owns.
func write(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		if err := os.Chown(path, callerUID(), -1); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func (s *snapshotter) take(c Caller, path, call string) (string, error) {
	return s.snapshot(context.Background(), c, path, call)
}

func refusedSnapshot(t *testing.T, s *snapshotter, c Caller, path, call, why string) {
	t.Helper()
	got, err := s.take(c, path, call)
	var pe *PathRefusal
	if err == nil || !errors.As(err, &pe) {
		t.Errorf("%s: Snapshot(%q) = %q, %v; want a PathRefusal", why, path, got, err)
	}
	if entries, _ := os.ReadDir(call); len(entries) != 0 {
		t.Errorf("%s: a refused path left %d file(s) in the call directory", why, len(entries))
	}
}

// The caller's own regular file, named by its exact absolute path, is copied
// into the call directory, 0600, keeping its name's suffix; the tool is
// handed the copy, never the caller's path.
func TestSnapshotCopiesTheCallersOwnFile(t *testing.T) {
	s, src, call := snapDirs(t)
	got, err := s.take(me(), write(t, filepath.Join(src, "policy.json"), `{"ok":true}`), call)
	if err != nil {
		t.Fatal(err)
	}
	b, rerr := os.ReadFile(got)
	fi, serr := os.Stat(got)
	if filepath.Dir(got) != call || filepath.Ext(got) != ".json" || rerr != nil || serr != nil ||
		string(b) != `{"ok":true}` || fi.Mode().Perm() != 0o600 {
		t.Errorf("snapshot %q holds %q (%v, %v)", got, b, rerr, serr)
	}
}

// Every other way to name a file is refused: another user's file, a link
// anywhere in the path or to another user's file, a second hard link, a
// descriptor path, a non-canonical spelling, something that is not a
// regular file, and a request on behalf of root or the daemon itself.
func TestSnapshotRefusesEveryOtherWayToNameAFile(t *testing.T) {
	s, src, call := snapDirs(t)
	real := filepath.Join(src, "real")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(real, 0o700))
	target := write(t, filepath.Join(real, "f.json"), "x")
	own := write(t, filepath.Join(src, "own.json"), "x")
	linked := write(t, filepath.Join(src, "linked.json"), "x")
	must(os.Link(linked, filepath.Join(src, "again.json")))
	must(os.Symlink(target, filepath.Join(src, "link.json")))
	must(os.Symlink(real, filepath.Join(src, "dirlink")))
	must(os.Symlink("/etc/hosts", filepath.Join(src, "hosts")))
	must(syscall.Mkfifo(filepath.Join(src, "fifo"), 0o600))
	open, err := os.Open(own)
	must(err)
	defer func() { _ = open.Close() }()

	cases := map[string]string{
		"a final symlink":                  filepath.Join(src, "link.json"),
		"a symlinked directory":            filepath.Join(src, "dirlink", "f.json"),
		"a symlink to another user's file": filepath.Join(src, "hosts"),
		"a file with a second link":        linked,
		"a descriptor path":                "/dev/fd/" + strconv.Itoa(int(open.Fd())),
		"a directory":                      src,
		"a FIFO, without blocking":         filepath.Join(src, "fifo"),
		"a missing file":                   filepath.Join(src, "missing"),
		"a relative path":                  "own.json",
		"a '..' path":                      src + "/../" + filepath.Base(src) + "/own.json",
		"a doubled separator":              src + "//own.json",
		"a '.' component":                  src + "/./own.json",
		"a trailing separator":             own + "/",
		"a NUL":                            own + "\x00",
		"an empty path":                    "",
	}
	cases["a root-owned file"] = "/etc/hosts"
	for why, p := range cases {
		refusedSnapshot(t, s, me(), p, call, why)
	}
	for why, c := range map[string]Caller{
		"another uid's file": caller(strconv.Itoa(callerUID() + 1)),
		"a root caller":      caller("0"),
		"a caller with no uid": {OS: "windows", SID: "S-1-5-21-1-2-3-1001",
			VerifiedBy: VerifiedByGetExtendedTCPTable, Cookie: "7"},
	} {
		refusedSnapshot(t, s, c, own, call, why)
	}
	s.daemonUID = callerUID()
	refusedSnapshot(t, s, me(), own, call, "the daemon's own uid")
}

// A file larger than the cap is refused rather than truncated.
func TestSnapshotRefusesAnOversizeFile(t *testing.T) {
	s, src, call := snapDirs(t)
	s.maxBytes = 8
	refusedSnapshot(t, s, me(), write(t, filepath.Join(src, "big"), "123456789"), call, "a file over the cap")
	if _, err := s.take(me(), write(t, filepath.Join(src, "fits"), "12345678"), call); err != nil {
		t.Errorf("a file exactly at the cap: %v", err)
	}
}

// A FIFO swapped in for the checked file after the lstat is refused, and on
// Linux it is never opened: the pin is an O_PATH handle, so while it is held
// the FIFO still has no reader, and a non-blocking writer open finds none.
func TestSnapshotRefusesAFIFOSwappedInAfterTheLook(t *testing.T) {
	s, src, call := snapDirs(t)
	p := write(t, filepath.Join(src, "f.json"), "x")
	s.hook = func(stage string) {
		switch stage {
		case "looked":
			if os.Remove(p) != nil || syscall.Mkfifo(p, 0o600) != nil {
				t.Error("could not swap in a FIFO")
			}
		case "pinned":
			w, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err == nil {
				_ = w.Close()
			}
			if runtime.GOOS == "linux" && !errors.Is(err, syscall.ENXIO) {
				t.Errorf("the pinned FIFO had a reader (%v); the pin opened it", err)
			}
		}
	}
	refusedSnapshot(t, s, me(), p, call, "a FIFO swapped in after the look")
}

// TOCTOU: the path is checked once and read through the descriptor that
// check opened. A swap after the open does not change what is copied; a
// file or a directory swapped between the first look and the open is
// refused; and a file written to during the copy is refused rather than
// handed on torn, even when its size and mtime are put back.
func TestSnapshotIsBoundToTheOpenedFileNotThePath(t *testing.T) {
	s, src, call := snapDirs(t)
	p := write(t, filepath.Join(src, "f.json"), "checked")
	at := func(stage string, act func()) {
		s.hook = func(got string) {
			if got == stage {
				act()
			}
		}
	}
	swapIn := func(name string) func() {
		evil := write(t, filepath.Join(src, name), "swapped")
		return func() {
			if err := os.Rename(evil, p); err != nil {
				t.Error(err)
			}
		}
	}

	// Unlinking the opened file moves its ctime, so whether this is copied
	// or refused depends on the clock's tick. Either is safe; the swapped
	// bytes never are.
	at("opened", swapIn("evil"))
	got, err := s.take(me(), p, call)
	var pe *PathRefusal
	if b, _ := os.ReadFile(got); err == nil && string(b) != "checked" || err != nil && !errors.As(err, &pe) {
		t.Errorf("after a swap past the open: %q, %v; want the checked bytes or a refusal", b, err)
	}

	at("looked", swapIn("evil2"))
	refusedSnapshot(t, s, me(), p, t.TempDir(), "a file swapped between the look and the open")

	dir := filepath.Join(src, "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	inDir := write(t, filepath.Join(dir, "f.json"), "x")
	at("looked", func() {
		if os.Rename(dir, dir+".moved") != nil || os.Symlink(dir+".moved", dir) != nil {
			t.Error("could not swap the directory for a link")
		}
	})
	refusedSnapshot(t, s, me(), inDir, t.TempDir(), "a directory swapped for a link between the look and the open")

	at("opened", func() { rewrite(t, p, " and more", false) })
	refusedSnapshot(t, s, me(), p, t.TempDir(), "a file appended to during the copy")

	q := write(t, filepath.Join(src, "g.json"), "checked")
	at("opened", func() { rewrite(t, q, "CHECKED", true) })
	refusedSnapshot(t, s, me(), q, t.TempDir(), "a file rewritten in place with its mtime put back")
}

// rewrite changes path while a snapshot copies it: it appends body, or with
// inPlace overwrites it at the same size and puts its mtime back, leaving
// only the ctime the kernel moved. It writes until the ctime has visibly
// moved, since a coarse clock can give the first write the creation's time.
func rewrite(t *testing.T, path, body string, inPlace bool) {
	var before, now unix.Stat_t
	if err := unix.Stat(path, &before); err != nil {
		t.Error(err)
		return
	}
	mtime := time.Unix(before.Mtim.Unix())
	flag := os.O_WRONLY | os.O_APPEND
	if inPlace {
		flag = os.O_WRONLY
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		f, err := os.OpenFile(path, flag, 0)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = f.WriteString(body)
		_ = f.Close()
		if inPlace {
			_ = os.Chtimes(path, mtime, mtime)
		}
		if unix.Stat(path, &now) == nil && now.Ctim != before.Ctim {
			if inPlace && (now.Size != before.Size || now.Mtim != before.Mtim) {
				t.Error("an in-place rewrite moved the size or the mtime")
			}
			return
		}
	}
	t.Error("the file's ctime never moved")
}

// A snapshot that cannot finish (a hung mount, a file that drips) is
// refused at the deadline, and what it copies after that is removed.
func TestSnapshotGivesUpAtTheDeadline(t *testing.T) {
	s, src, call := snapDirs(t)
	s.timeout = 50 * time.Millisecond
	release, cleaned := make(chan struct{}), make(chan struct{})
	s.hook = func(stage string) {
		switch stage {
		case "opened":
			<-release
		case "abandoned":
			close(cleaned)
		}
	}
	refusedSnapshot(t, s, me(), write(t, filepath.Join(src, "f.json"), "x"), call, "a snapshot past its deadline")
	close(release)
	<-cleaned
	if entries, _ := os.ReadDir(call); len(entries) != 0 {
		t.Errorf("an abandoned snapshot left %d file(s) in the call directory", len(entries))
	}
}

// Abandoned snapshots still hold their slot until the blocked read returns,
// so repeated timeouts against a hung mount stop at the limit: the next call
// is refused at once, and a slot comes back only when a worker finishes.
func TestSnapshotBoundsPendingWorkers(t *testing.T) {
	s, src, call := snapDirs(t)
	s.timeout = 20 * time.Millisecond
	s.slots = make(chan struct{}, 2)
	release, finished := make(chan struct{}), make(chan struct{}, 4)
	s.hook = func(stage string) {
		switch stage {
		case "opened":
			<-release
		case "abandoned":
			finished <- struct{}{}
		}
	}
	p := write(t, filepath.Join(src, "f.json"), "x")
	for i := 0; i < 2; i++ {
		refusedSnapshot(t, s, me(), p, call, "a snapshot past its deadline")
	}
	start := time.Now()
	_, err := s.take(me(), p, call)
	var pe *PathRefusal
	if !errors.As(err, &pe) || time.Since(start) > s.timeout {
		t.Fatalf("a third snapshot with two workers still blocked: %v after %s; want an immediate refusal", err, time.Since(start))
	}
	close(release)
	<-finished
	<-finished
	s.hook = nil
	if _, err := s.take(me(), p, call); err != nil {
		t.Fatalf("a snapshot after the blocked workers finished: %v", err)
	}
}
