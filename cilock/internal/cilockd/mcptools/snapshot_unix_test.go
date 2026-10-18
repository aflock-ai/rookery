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
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
)

// snapDirs returns a snapshotter for a daemon that is not the test's uid
// (the test calls as its own), and a caller-side and a call directory with
// every symlink in their own path resolved (macOS's /var is one), so a test
// path holds only the links the test plants.
func snapDirs(t *testing.T) (s *snapshotter, src, call string) {
	t.Helper()
	s = &snapshotter{maxBytes: maxSnapshotBytes, daemonUID: -1}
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
	return s.snapshot(c, path, call)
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
