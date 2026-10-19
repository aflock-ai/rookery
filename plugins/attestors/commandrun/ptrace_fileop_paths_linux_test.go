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
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// #13337 (Adobe F25): under ptrace, `cd src/main && mv cp.java moved.java`
// was recorded as cp.java -> moved.java with no directory, so a path rule on
// src/ could not see a planted file renamed over a source file, and `sed -i`
// (rename(2) of its temp file onto the target) was not recorded at all. The
// ptrace backend handled renameat2 only and stored the raw path strings;
// unlinkat and fchmodat had the same raw-path problem.

func renamed(rc *CommandRun, oldPath, newPath string) bool {
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, r := range fo.Renames {
				if (oldPath == "" || r.OldPath == oldPath) && r.NewPath == newPath {
					return true
				}
			}
		}
	}
	return false
}

func deleted(rc *CommandRun, path string) bool {
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, d := range fo.Deletes {
				if d.Path == path {
					return true
				}
			}
		}
	}
	return false
}

func chmodded(rc *CommandRun, path string) bool {
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, c := range fo.PermChanges {
				if c.Path == path {
					return true
				}
			}
		}
	}
	return false
}

func fileOpPaths(rc *CommandRun) []string {
	var out []string
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, r := range fo.Renames {
			out = append(out, "rename "+r.OldPath+" -> "+r.NewPath)
		}
		for _, d := range fo.Deletes {
			out = append(out, "delete "+d.Path)
		}
		for _, c := range fo.PermChanges {
			out = append(out, "chmod "+c.Path)
		}
	}
	return out
}

// traceUnderPtrace runs argv in dir under the ptrace backend, eBPF forced
// unavailable and fanotify off. A non-zero exit fails the test.
func traceUnderPtrace(t *testing.T, dir string, argv []string) *CommandRun {
	t.Helper()
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	rc, err := runAutoTraced(t, dir, argv)
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != traceModePtrace.String() {
		t.Fatalf("backend = %q, want ptrace", rc.resolvedTraceBackend)
	}
	return rc
}

// realTempDir is t.TempDir() through any symlink, since the tracer names
// paths as the kernel resolves the tracee's cwd.
func realTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The customer's repro: mv, sed -i, rm and chmod run inside src/main.
func TestPtraceRecordsFileOpsWithAbsolutePaths(t *testing.T) {
	dir := realTempDir(t)
	src := filepath.Join(dir, "src", "main")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	sh := copyExecutable(t, "sh", bin)
	cp := copyExecutable(t, "cp", bin)
	sed := copyExecutable(t, "sed", bin)
	mv := copyExecutable(t, "mv", bin)
	rm := copyExecutable(t, "rm", bin)
	chmod := copyExecutable(t, "chmod", bin)
	script := "cd src/main; echo x > a.java; " + cp + " a.java cp.java; " + sed + " -i s/x/q/ a.java; " +
		mv + " cp.java moved.java; " + chmod + " +x a.java; " + cp + " a.java gone.java; " + rm + " gone.java"
	rc := traceUnderPtrace(t, dir, []string{sh, "-c", script})

	if !renamed(rc, filepath.Join(src, "cp.java"), filepath.Join(src, "moved.java")) {
		t.Errorf("mv cp.java moved.java in src/main is not recorded with absolute paths; fileops=%v", fileOpPaths(rc))
	}
	if !renamed(rc, "", filepath.Join(src, "a.java")) {
		t.Errorf("sed -i's rename of its temp file onto a.java is not recorded; fileops=%v", fileOpPaths(rc))
	}
	if !chmodded(rc, filepath.Join(src, "a.java")) {
		t.Errorf("chmod +x a.java is not recorded with its absolute path; fileops=%v", fileOpPaths(rc))
	}
	if !deleted(rc, filepath.Join(src, "gone.java")) {
		t.Errorf("rm gone.java is not recorded with its absolute path; fileops=%v", fileOpPaths(rc))
	}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, r := range fo.Renames {
				if !filepath.IsAbs(r.OldPath) || !filepath.IsAbs(r.NewPath) {
					t.Errorf("rename recorded with a relative path: %q -> %q", r.OldPath, r.NewPath)
				}
			}
		}
	}
}

// fileOpsAtCSource issues each path file-op syscall the way a program that
// holds a directory descriptor does: relative to that descriptor, from a cwd
// that is NOT the directory. A record made against the cwd names the decoy
// directory; only the dirfd names the right one. rename(2) and the legacy
// unlink/chmod are issued directly from the cwd. fchmod(fd) and
// fchmodat2(fd, "", mode, AT_EMPTY_PATH) change the file a descriptor
// refers to, with no path at all; a kernel without fchmodat2 (before 6.6)
// leaves a "nosys" marker so the test knows that case did not run.
//
// Argv: <self> <dir> ; cwd is the parent of <dir>, which holds a decoy of
// each name.
const fileOpsAtCSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int d = open(argv[1], O_RDONLY | O_DIRECTORY);
    if (d < 0) { perror("open dir"); return 3; }
    if (renameat(d, "a", d, "b") != 0) { perror("renameat"); return 4; }
    if (renameat2(d, "c", d, "e", 0) != 0) { perror("renameat2"); return 5; }
    if (unlinkat(d, "f", 0) != 0) { perror("unlinkat"); return 6; }
    if (fchmodat(d, "g", 0755, 0) != 0) { perror("fchmodat"); return 7; }
    if (chdir(argv[1]) != 0) return 8;
    if (rename("h", "i") != 0) { perror("rename"); return 9; }
    if (unlink("j") != 0) { perror("unlink"); return 10; }
    if (chmod("k", 0700) != 0) { perror("chmod"); return 11; }
    int l = open("l", O_RDONLY);
    if (l < 0 || fchmod(l, 0711) != 0) { perror("fchmod"); return 12; }
    close(l);
    int m = open("m", O_RDONLY);
    if (m < 0) return 13;
    long rc = syscall(452, m, "", 0750, AT_EMPTY_PATH); /* fchmodat2 */
    if (rc != 0) {
        if (errno != ENOSYS) { perror("fchmodat2"); return 14; }
        int n = open("nosys", O_WRONLY | O_CREAT, 0644);
        if (n >= 0) close(n);
    }
    close(m);
    return 0;
}
`

func TestPtraceResolvesFileOpPathsAgainstTheDirfd(t *testing.T) {
	dir := realTempDir(t)
	prog := compileC(t, dir, "fileopsat", fileOpsAtCSource)
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "c", "f", "g", "h", "j", "k", "l", "m"} {
		for _, d := range []string{dir, target} { // the decoy in the cwd, and the real one
			if err := os.WriteFile(filepath.Join(d, n), []byte(n), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	rc := traceUnderPtrace(t, dir, []string{prog, "target"})
	in := func(n string) string { return filepath.Join(target, n) }
	if !renamed(rc, in("a"), in("b")) {
		t.Errorf("renameat(dirfd) not recorded against the dirfd; fileops=%v", fileOpPaths(rc))
	}
	if !renamed(rc, in("c"), in("e")) {
		t.Errorf("renameat2(dirfd) not recorded against the dirfd; fileops=%v", fileOpPaths(rc))
	}
	if !renamed(rc, in("h"), in("i")) {
		t.Errorf("rename(2) not recorded against the cwd; fileops=%v", fileOpPaths(rc))
	}
	if !deleted(rc, in("f")) || !deleted(rc, in("j")) {
		t.Errorf("unlinkat(dirfd) or unlink(2) not recorded against the right directory; fileops=%v", fileOpPaths(rc))
	}
	if !chmodded(rc, in("g")) || !chmodded(rc, in("k")) {
		t.Errorf("fchmodat(dirfd) or chmod(2) not recorded against the right directory; fileops=%v", fileOpPaths(rc))
	}
	if !chmodded(rc, in("l")) {
		t.Errorf("fchmod(fd) not recorded against the file the descriptor refers to; fileops=%v", fileOpPaths(rc))
	}
	if _, err := os.Stat(in("nosys")); err == nil {
		t.Log("kernel has no fchmodat2: the AT_EMPTY_PATH case did not run on this host")
	} else if !chmodded(rc, in("m")) {
		t.Errorf("fchmodat2(fd, \"\", AT_EMPTY_PATH) not recorded against the file the descriptor refers to; fileops=%v", fileOpPaths(rc))
	}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, c := range fo.PermChanges {
				if !filepath.IsAbs(c.Path) {
					t.Errorf("permission change recorded with an unplaced path %q", c.Path)
				}
			}
		}
	}
}

// A base the tracer cannot read (the process is gone, or the descriptor is
// not open) is reported as unresolved, never as a resolved path; an empty
// path names the descriptor's file only with AT_EMPTY_PATH.
func TestResolveAtPathReportsAnUnreadableBase(t *testing.T) {
	const gone = 1 << 30 // above pid_max: no such process
	for _, tc := range []struct {
		dirfd     int32
		path      string
		emptyPath bool
	}{
		{unix.AT_FDCWD, "rel", false},
		{3, "rel", false},
		{3, "", true},
		{unix.AT_FDCWD, "", true},
	} {
		if got, ok := resolveAtPath(gone, tc.dirfd, tc.path, tc.emptyPath); ok {
			t.Errorf("resolveAtPath(gone, %d, %q, %v) = %q, ok; want unresolved", tc.dirfd, tc.path, tc.emptyPath, got)
		}
	}
	// An absolute path still needs the process's root (it may be chrooted),
	// so a process that is gone cannot place one: the name is kept, unplaced.
	if got, ok := resolveAtPath(gone, unix.AT_FDCWD, "/abs/x", false); ok || got != "/abs/x" {
		t.Errorf("absolute path for a process whose root cannot be read: got %q, %v; want the name, unplaced", got, ok)
	}
	self := os.Getpid()
	if got, ok := resolveAtPath(self, unix.AT_FDCWD, "/abs/x", false); !ok || got != "/abs/x" {
		t.Errorf("absolute path under cilock's own root: got %q, %v", got, ok)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fd := int32(f.Fd())
	resolvedCwd, _ := filepath.EvalSymlinks(cwd)
	if got, ok := resolveAtPath(self, fd, "", true); !ok || (got != cwd && got != resolvedCwd) {
		t.Errorf("AT_EMPTY_PATH on a descriptor for %s resolved to %q, %v", cwd, got, ok)
	}
	// The cwd of a tracee in a known directory: this process's is the
	// leader's, which need not be the one os.Getwd reports (#14020).
	dir := realTempDir(t)
	tracee, _ := standInTracee(t, dir, waitScript)
	if got, ok := resolveAtPath(tracee, unix.AT_FDCWD, "", true); !ok || got != dir {
		t.Errorf("AT_EMPTY_PATH with AT_FDCWD names the cwd %s, got %q, %v", dir, got, ok)
	}
}
