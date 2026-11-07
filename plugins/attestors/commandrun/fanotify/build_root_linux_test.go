// jade:ring local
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

//go:build linux

package fanotify

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A chrooted cilock's handler reads each name from outside the build's root
// (#17174): underBuildRoot puts it back in the build's terms, and refuses a
// name that is not under the root instead of passing it through, where it
// could be the in-root name of another file.
func TestUnderBuildRootNamesOnlyFilesUnderTheRoot(t *testing.T) {
	const jail = "/var/tmp/redteam-chroot1"
	for _, tc := range []struct {
		root, name, want string
		ok               bool
	}{
		{"", "/etc/passwd", "/etc/passwd", true},
		{"/", "/etc/passwd", "/etc/passwd", true},
		{jail, jail + "/var/tmp/dep.whl", "/var/tmp/dep.whl", true},
		{jail, jail, "/", true},
		{jail, jail + "/", "", false},
		{jail, jail + "/tmp/cc1.s (deleted)", "/tmp/cc1.s (deleted)", true},
		// A file outside the jail: its own name is the in-root name of
		// another file, so it gets none.
		{jail, "/etc/passwd", "", false},
		{jail, "/var/tmp/dep.whl", "", false},
		// A sibling directory sharing the root's name as a string prefix.
		{jail, jail + "0/etc/passwd", "", false},
		{jail, jail + " (deleted)/x", "", false},
	} {
		got, ok := underBuildRoot(tc.root, tc.name)
		if got != tc.want || ok != tc.ok {
			t.Errorf("underBuildRoot(%q, %q) = %q, %v; want %q, %v", tc.root, tc.name, got, ok, tc.want, tc.ok)
		}
	}
	// One-to-one: no two names map to one.
	names := []string{"/", "/a", "/a/b", jail, jail + "/", jail + "/a", jail + "/a/b", jail + "/" + jail + "/a", jail + "x/a"}
	seen := map[string]string{}
	for _, n := range names {
		got, ok := underBuildRoot(jail, n)
		if !ok {
			continue
		}
		if prev, dup := seen[got]; dup {
			t.Errorf("%q and %q both named %q", prev, n, got)
		}
		seen[got] = n
	}
}

// fdPath names a descriptor's file relative to the build root it was given.
func TestFdPathIsRelativeToTheBuildRoot(t *testing.T) {
	dir := t.TempDir()
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	file := filepath.Join(dir, "sub", "dep.whl")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil { //nolint:gosec // test dir
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	for _, tc := range []struct {
		root, want string
		ok         bool
	}{
		{"", file, true},
		{dir, "/sub/dep.whl", true},
		{filepath.Join(dir, "other"), "", false},
	} {
		h := &Handler{}
		h.SetBuildRoot(tc.root)
		got, ok := h.fdPath(int32(fd)) //nolint:gosec // a descriptor number
		if got != tc.want || ok != tc.ok {
			t.Errorf("root %q: fdPath = %q, %v; want %q, %v", tc.root, got, ok, tc.want, tc.ok)
		}
	}
}
