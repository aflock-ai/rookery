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

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The ptrace backend used to hash an openat at syscall ENTRY by reopening the
// path string it read from the tracee's registers. A relative path resolved
// against cilock's cwd, not the tracee's, and the openat dirfd was ignored, so
// a build step that ran `cd sub && cat x.h` was recorded as reading "x.h" with
// the digest of the workdir's x.h: another file's content signed under the
// path. Found 2026-10-13 from the tracer-parity model (ptrace_path_identity_
// unsound) and reproduced on the tracebench host. These pin the fix: the open
// is recorded at syscall EXIT, through the descriptor the kernel returned,
// while the tracee is stopped.

func TestPtraceRelativeOpenAfterChdirBindsTheFileRead(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(dir, "x.h")
	read := filepath.Join(dir, "sub", "x.h")
	if err := os.WriteFile(decoy, []byte("A: the file in the workdir\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(read, []byte("B: the file the build read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	cat := copyExecutable(t, "cat", filepath.Join(dir, "bin"))
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", "cd sub && " + cat + " x.h >/dev/null"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != traceModePtrace.String() {
		t.Fatalf("backend = %q, want ptrace", rc.resolvedTraceBackend)
	}
	p := findProgram(rc, "cat")
	if p == nil {
		t.Fatal("no process recorded for cat")
	}
	realRead, err := filepath.EvalSymlinks(read)
	if err != nil {
		t.Fatal(err)
	}
	want, decoyHex := fileSHA256(t, read), fileSHA256(t, decoy)
	var bound bool
	for path, d := range p.OpenedFiles {
		got := firstHex(d)
		if got == decoyHex {
			t.Errorf("cat's open recorded as %q with the WORKDIR x.h's digest: another file signed under the path", path)
		}
		if path == read || path == realRead {
			bound = true
			if got != want {
				t.Errorf("%s recorded with digest %s, want %s", path, got, want)
			}
		}
		if !filepath.IsAbs(path) && strings.HasSuffix(path, "x.h") {
			t.Errorf("open recorded under the unresolved relative path %q", path)
		}
	}
	if !bound {
		t.Errorf("cat's read of %s is not recorded; openedfiles=%v", read, keysOf(p.OpenedFiles))
	}
}

// The record names the path the build opened, made absolute against the
// tracee (as the eBPF backend does), and its digest is the content of the file
// the kernel returned the descriptor for. Through a symlink those differ: the
// path is the link, the content is the target's.
func TestPtraceOpenDigestComesFromTheReturnedDescriptor(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("through a symlink\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	cat := copyExecutable(t, "cat", filepath.Join(dir, "bin"))
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", cat + " link.txt >/dev/null"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	p := findProgram(rc, "cat")
	if p == nil {
		t.Fatal("no process recorded for cat")
	}
	var d = p.OpenedFiles[link]
	if d == nil {
		realDir, _ := filepath.EvalSymlinks(dir)
		d = p.OpenedFiles[filepath.Join(realDir, "link.txt")]
	}
	if d == nil {
		t.Fatalf("the open of %s is not recorded with a digest; openedfiles=%v", link, keysOf(p.OpenedFiles))
	}
	if got, want := firstHex(d), fileSHA256(t, target); got != want {
		t.Errorf("%s digest %s, want the target's %s", link, got, want)
	}
}

// dotDotTree builds work/link -> other/sub, with other/input (what
// `link/../input` reaches) and a decoy work/input (what a lexical Clean of
// work/link/../input names). It returns the work dir, the file read and the
// decoy.
func dotDotTree(t *testing.T) (work, read, decoy string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work = filepath.Join(dir, "work")
	for _, d := range []string{work, filepath.Join(dir, "other", "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "other", "sub"), filepath.Join(work, "link")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	read, decoy = filepath.Join(dir, "other", "input"), filepath.Join(work, "input")
	if err := os.WriteFile(read, []byte("B: the file link/../input reaches\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoy, []byte("A: the file a lexical clean names\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return work, read, decoy
}

// `..` after a symlink climbs out of the link's TARGET. filepath.Join and
// filepath.Clean resolve it lexically, so link/../input was recorded as
// work/input with other/input's digest: one file's content signed under
// another's path.
func TestResolveTraceePathDotDotAfterASymlinkNamesTheFileOpened(t *testing.T) {
	work, read, decoy := dotDotTree(t)
	dirfd, err := unix.Open(work, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirfd)
	pid := os.Getpid()
	for _, c := range []struct {
		name  string
		dirfd int32
		path  string
	}{
		{"relative to a dirfd", int32(dirfd), "link/../input"}, //nolint:gosec // a small descriptor
		{"absolute", unix.AT_FDCWD, filepath.Join(work, "link") + "/../input"},
	} {
		fd, err := unix.Openat(int(c.dirfd), c.path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("%s: openat %q: %v", c.name, c.path, err)
		}
		got := resolveTraceePath(pid, c.dirfd, c.path, fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
		unix.Close(fd)
		if got == decoy {
			t.Errorf("%s: %q recorded as %s, the lexically cleaned path of a different file", c.name, c.path, got)
		} else if got != read {
			t.Errorf("%s: %q recorded as %q, want %s", c.name, c.path, got, read)
		}
	}
}

func TestPtraceDotDotAfterASymlinkBindsTheFileRead(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	work, read, decoy := dotDotTree(t)
	sh := copyExecutable(t, "sh", filepath.Join(filepath.Dir(work), "bin"))
	cat := copyExecutable(t, "cat", filepath.Join(filepath.Dir(work), "bin"))
	rc, err := runAutoTraced(t, work, []string{sh, "-c", cat + " link/../input >/dev/null"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	p := findProgram(rc, "cat")
	if p == nil {
		t.Fatal("no process recorded for cat")
	}
	if d, ok := p.OpenedFiles[decoy]; ok {
		t.Errorf("cat's read of link/../input recorded under %s (digest %s): that path is a different file", decoy, firstHex(d))
	}
	if got, want := firstHex(p.OpenedFiles[read]), fileSHA256(t, read); got != want {
		t.Errorf("%s recorded with digest %q, want %s; openedfiles=%v", read, got, want, keysOf(p.OpenedFiles))
	}
}

// An O_PATH open records the file with no digest, since nothing was read. A
// later O_RDONLY open of the same file in the same process does read it, so
// it must be hashed: the per-process "already opened" skip used to return on
// the nil entry and leave the readable file without a digest.
func TestPtraceOpenPathThenReadRecordsTheDigest(t *testing.T) {
	p := newDigestTestContext(t)
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("read after an O_PATH open\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	for _, flags := range []int{unix.O_PATH, unix.O_RDONLY, unix.O_PATH} {
		fd, err := unix.Open(path, flags, 0)
		if err != nil {
			t.Fatalf("open flags=%#x: %v", flags, err)
		}
		p.recordOpenAt(pid, pendingOpen{path: path, dirfd: unix.AT_FDCWD, flags: flags}, int64(fd))
		unix.Close(fd)
	}
	d, ok := p.getProcInfo(pid).OpenedFiles[path]
	if !ok {
		t.Fatalf("%s not recorded", path)
	}
	if got, want := firstHex(d), fileSHA256(t, path); got != want {
		t.Errorf("after O_PATH, O_RDONLY, O_PATH: digest %q, want %s (the O_RDONLY open read it)", got, want)
	}
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
