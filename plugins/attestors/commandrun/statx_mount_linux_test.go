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

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// statx reports a mount id only from Linux 5.8. Before that (RHEL and Rocky 8
// run 4.18) every path-op placement that needs one (traceeView, magic links,
// chmod targets) failed, and a traced build reported each rename, unlink and
// chmod as a lost syscall stop. The mount id is also reported by
// name_to_handle_at and in /proc/self/fdinfo, so it is read from those, for
// the very object one O_PATH open describes.

// On every kernel, statxMount must answer for ordinary paths.
func TestStatxMountAnswersOnThisKernel(t *testing.T) {
	for _, p := range []string{"/", "/proc", os.TempDir()} {
		if _, ok := statMount(p); !ok {
			t.Errorf("statMount(%q) gave no answer; path ops on this kernel would all be lost", p)
		}
	}
}

// The fdinfo answer must be the kernel's own: where statx reports the mount
// id, both must agree on every kind of lookup the tracer makes.
func TestStatxMountFallbackMatchesStatx(t *testing.T) {
	var probe unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, "/", 0, unix.STATX_MNT_ID, &probe); err != nil || probe.Mask&unix.STATX_MNT_ID == 0 {
		t.Skip("statx reports no mount id here (Linux before 5.8); nothing to compare against")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "l")
	if err := os.Symlink("/proc", link); err != nil {
		t.Fatal(err)
	}
	dirfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dirfd) }()

	for _, tc := range []struct {
		name  string
		dirfd int
		path  string
		flags int
	}{
		{"root", unix.AT_FDCWD, "/", 0},
		{"procfs", unix.AT_FDCWD, "/proc", 0},
		{"proc self root", unix.AT_FDCWD, "/proc/self/root", 0},
		{"file", unix.AT_FDCWD, file, 0},
		{"relative to a dirfd", dirfd, "f", 0},
		{"symlink followed", unix.AT_FDCWD, link, 0},
		{"symlink itself", unix.AT_FDCWD, link, unix.AT_SYMLINK_NOFOLLOW},
		{"the dirfd itself", dirfd, "", unix.AT_EMPTY_PATH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, ok := statxMount(tc.dirfd, tc.path, tc.flags)
			if !ok {
				t.Fatal("statx gave no answer")
			}
			got, ok := statxMountByFD(tc.dirfd, tc.path, tc.flags)
			if !ok || got != want {
				t.Fatalf("fdinfo answer %+v (ok=%v), statx answer %+v", got, ok, want)
			}
		})
	}
	if _, ok := statxMountByFD(unix.AT_FDCWD, filepath.Join(dir, "missing"), 0); ok {
		t.Fatal("a missing path must give no answer")
	}
}
