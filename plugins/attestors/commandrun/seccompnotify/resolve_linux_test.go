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

package seccompnotify

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestResolve(t *testing.T) {
	for _, c := range []struct{ base, p, want string }{
		{"/w", "/a/../b", "/b"},
		{"/w", "x/y", "/w/x/y"},
		{"/w/sub", "../z", "/w/z"},
		{"/w", "./a/./b", "/w/a/b"},
		{"/", "etc/hosts", "/etc/hosts"},
	} {
		if got := resolve(c.base, c.p); got != c.want {
			t.Errorf("resolve(%q, %q) = %q, want %q", c.base, c.p, got, c.want)
		}
	}
}

// The kernel follows a symlink before it applies "..", so a lexical clean
// would name a different file than the one the command opened.
func TestResolveDotDotAfterASymlink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"outside/sub", "w"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "outside/sub"), filepath.Join(dir, "w/link")); err != nil {
		t.Fatal(err)
	}
	w := filepath.Join(dir, "w")
	for _, c := range []struct{ p, want string }{
		{"link/../input", filepath.Join(dir, "outside/input")},
		{"link/./../input", filepath.Join(dir, "outside/input")},
		{"link/../../x", filepath.Join(dir, "x")},
		{"nolink/../input", filepath.Join(w, "input")}, // absent prefix: lexical, the open fails anyway
	} {
		if got := resolve(w, c.p); got != c.want {
			t.Errorf("resolve(%q, %q) = %q, want %q", w, c.p, got, c.want)
		}
	}
}

func TestIsWriteOpen(t *testing.T) {
	const (
		oDirectory = 0o200000
		oCloexec   = 0o2000000
		oNonblock  = 0o4000
	)
	for _, c := range []struct {
		name  string
		flags uint64
		want  bool
	}{
		{"rdonly", unix.O_RDONLY, false},
		{"wronly", unix.O_WRONLY, true},
		{"rdwr", unix.O_RDWR, true},
		{"creat", unix.O_RDONLY | unix.O_CREAT, true},
		{"trunc", unix.O_RDONLY | unix.O_TRUNC, true},
		{"append", unix.O_RDONLY | unix.O_APPEND, true},
		{"tmpfile", oTmpfile | unix.O_RDWR, true},
		{"tmpfile read side", oTmpfile, true},
		{"directory read", oDirectory, false}, // a directory open must not look like a write
		{"cloexec nonblock", oCloexec | oNonblock, false},
	} {
		if got := isWriteOpen(c.flags); got != c.want {
			t.Errorf("%s (%#o): %v, want %v", c.name, c.flags, got, c.want)
		}
	}
}

// Every syscall the filter notifies must say where its path is, or the loop
// records nothing for it and says nothing about it.
func TestEveryTrappedSyscallHasASpec(t *testing.T) {
	for _, e := range nativeABI().trap {
		sp, ok := specs[e.name]
		if !ok {
			t.Errorf("trapped %s has no spec", e.name)
			continue
		}
		for _, i := range []int{sp.dirfd, sp.path, sp.flags, sp.emptyArg} {
			if i < -1 || i > 5 {
				t.Errorf("%s: argument index %d out of range", e.name, i)
			}
		}
		if sp.kind != "gap" && sp.kind != "list" && sp.path < 0 {
			t.Errorf("%s: a %s syscall needs a path argument", e.name, sp.kind)
		}
	}
}

func TestReadStringFromAProcess(t *testing.T) {
	pid := os.Getpid()
	b := append([]byte("/tmp/probe/file"), 0)
	got, err := readString(pid, uint64(uintptrOf(&b[0])))
	if err != nil || got != "/tmp/probe/file" {
		t.Fatalf("readString = %q, %v", got, err)
	}

	pg := os.Getpagesize()
	m, err := unix.Mmap(-1, 0, 2*pg, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	// A string that crosses a page boundary inside a mapped region.
	copy(m[pg-3:], "abcdef\x00")
	got, err = readString(pid, uint64(uintptrOf(&m[pg-3])))
	if err != nil || got != "abcdef" {
		t.Errorf("page-crossing readString = %q, %v", got, err)
	}
	// An unterminated string that runs into an unmapped page is an error, not
	// a silently short path.
	if err := unix.Munmap(m); err != nil {
		t.Fatal(err)
	}
	m2, err := unix.Mmap(-1, 0, 2*pg, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m2)
	for i := pg - 4; i < pg; i++ { // no NUL before the protected page
		m2[i] = 'x'
	}
	if err := unix.Mprotect(m2[pg:], unix.PROT_NONE); err != nil {
		t.Fatal(err)
	}
	if got, err := readString(pid, uint64(uintptrOf(&m2[pg-4]))); err == nil {
		t.Errorf("read into an inaccessible page returned %q, nil", got)
	}
}

// A path of 4096 bytes or more is ENAMETOOLONG even when the read starts one
// byte into a page, so the per-page chunks must not add up past the limit.
func TestReadStringHonoursTheLengthLimitWhenUnaligned(t *testing.T) {
	pg := os.Getpagesize()
	m, err := unix.Mmap(-1, 0, 4*pg, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m)
	for i := range m {
		m[i] = 'x'
	}
	start := pg + 1 // one byte into a page
	m[start+5000] = 0
	if got, err := readString(os.Getpid(), uint64(uintptrOf(&m[start]))); err != unix.ENAMETOOLONG {
		t.Errorf("5000-byte string: got len %d, %v; want ENAMETOOLONG", len(got), err)
	}
	m[start+4094] = 0 // 4094 bytes plus NUL fits
	if got, err := readString(os.Getpid(), uint64(uintptrOf(&m[start]))); err != nil || len(got) != 4094 {
		t.Errorf("4094-byte string: got len %d, %v", len(got), err)
	}
}

func TestProcLinkNamesAnFDsTarget(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := procLink(os.Getpid(), "fd/"+strconv.Itoa(int(f.Fd())))
	if err != nil || got != dir {
		t.Errorf("procLink fd = %q, %v; want %q", got, err, dir)
	}
}

func uintptrOf(p *byte) uintptr { return uintptr(unsafe.Pointer(p)) }
