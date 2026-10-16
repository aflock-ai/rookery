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
	"os/exec"
	"path/filepath"
	"testing"
)

// #13336 (Adobe F24): under ptrace, a shell redirect, cp, dd and a Python
// open('w') left no fileOps.writes entry, so a policy such as "nothing in the
// build writes under src/" held only on eBPF. The ptrace backend recorded a
// write only for write(2)/pwrite64(2) on fd > 2: the shell and dd move the
// target onto fd 1, cp copies with copy_file_range, and a write-intent open
// was kept as an opened file with no write. These pin every way a process can
// put bytes in a file it holds: the open that grants the write, and each
// syscall that writes through a descriptor.

// writeRecorded reports whether any process recorded a write to path.
func writeRecorded(rc *CommandRun, path string) bool {
	alt, _ := filepath.EvalSymlinks(path)
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, w := range fo.Writes {
			if w.Path == path || (alt != "" && w.Path == alt) {
				return true
			}
		}
	}
	return false
}

// writeRecords counts the writes recorded for path.
func writeRecords(rc *CommandRun, path string) int {
	alt, _ := filepath.EvalSymlinks(path)
	n := 0
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				if w.Path == path || (alt != "" && w.Path == alt) {
					n++
				}
			}
		}
	}
	return n
}

func writtenPaths(rc *CommandRun) []string {
	var out []string
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				out = append(out, w.Path)
			}
		}
	}
	return out
}

func runPtraceOnly(t *testing.T, dir string, argv []string) *CommandRun {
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

// The customer's repro: every tool that writes a file is recorded as writing
// it, with the path made absolute against the directory it ran in.
func TestPtraceRecordsTheWritesOfEveryCommonWriter(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src", "main")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	sh := copyExecutable(t, "sh", bin)
	tee := copyExecutable(t, "tee", bin)
	cp := copyExecutable(t, "cp", bin)
	dd := copyExecutable(t, "dd", bin)
	script := "cd src/main; echo x > redirect.java; echo y | " + tee + " tee.java >/dev/null; " +
		cp + " redirect.java cp.java; " + dd + " if=redirect.java of=dd.java 2>/dev/null; " +
		"echo z >> redirect.java"
	want := []string{"redirect.java", "tee.java", "cp.java", "dd.java"}
	if py, err := exec.LookPath("python3"); err == nil {
		script += "; " + py + ` -c "open('py.java','w').write('p')"`
		want = append(want, "py.java")
	} else {
		t.Log("no python3: the python writer is not exercised on this host")
	}
	rc := runPtraceOnly(t, dir, []string{sh, "-c", script})
	for _, name := range want {
		if p := filepath.Join(src, name); !writeRecorded(rc, p) {
			t.Errorf("no write recorded for %s; writes=%v", p, writtenPaths(rc))
		}
	}
	for _, p := range writtenPaths(rc) {
		if !filepath.IsAbs(p) {
			t.Errorf("write recorded under the unresolved relative path %q", p)
		}
	}
}

// writeSyscallsCSource writes to each of its argument files through a
// different syscall. Every file is opened O_RDWR with no O_CREAT, O_TRUNC or
// O_APPEND. That open is write intent and records one write (an O_RDWR
// descriptor can change the file through a mapping); the syscall that moved
// the bytes must record a second. "fd1" is moved onto stdout first, the shape
// of `cmd > f` and dd.
//
// The last three cover the open side: an mmap writer that never calls
// write(2) (ld, gold), O_RDONLY|O_TRUNC (Linux truncates), and a process
// that read a file before reopening it to overwrite it.
const writeSyscallsCSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <unistd.h>

static int rw(const char *p) {
    int fd = open(p, O_RDWR);
    if (fd < 0) { perror(p); _exit(10); }
    return fd;
}

int main(int argc, char **argv) {
    if (argc != 13) { fprintf(stderr, "argc %d\n", argc); return 2; }
    const char *in = argv[1];
    char buf[8] = "payload";
    struct iovec iov = { buf, 7 };
    int fd;

    fd = rw(argv[2]); if (write(fd, buf, 7) != 7) return 3; close(fd);
    fd = rw(argv[3]); if (pwrite(fd, buf, 7, 0) != 7) return 4; close(fd);
    fd = rw(argv[4]); if (writev(fd, &iov, 1) != 7) return 5; close(fd);
    fd = rw(argv[5]); if (pwritev(fd, &iov, 1, 0) != 7) return 6; close(fd);
    fd = rw(argv[6]); if (pwritev2(fd, &iov, 1, 0, 0) != 7) return 7; close(fd);

    int src = open(in, O_RDONLY);
    if (src < 0) return 8;
    fd = rw(argv[7]); if (sendfile(fd, src, NULL, 7) != 7) return 9; close(fd);
    lseek(src, 0, SEEK_SET);
    fd = rw(argv[8]); if (copy_file_range(src, NULL, fd, NULL, 7, 0) != 7) return 11; close(fd);
    int pfd[2];
    if (pipe(pfd) != 0 || write(pfd[1], buf, 7) != 7) return 12;
    fd = rw(argv[9]); if (splice(pfd[0], NULL, fd, NULL, 7, 0) != 7) return 13; close(fd);

    fd = rw(argv[10]);
    if (dup2(fd, 1) != 1) return 14;
    close(fd);
    if (write(1, buf, 7) != 7) return 15;

    fd = open(argv[11], O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, 7) != 0) return 16;
    char *m = mmap(NULL, 7, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) return 17;
    memcpy(m, buf, 7);
    msync(m, 7, MS_SYNC);
    munmap(m, 7);
    close(fd);

    fd = open(argv[12], O_RDONLY | O_TRUNC);
    if (fd < 0) return 18;
    close(fd);

    char r[8];
    fd = open(in, O_RDONLY);
    if (fd < 0 || read(fd, r, sizeof r) < 0) return 19;
    close(fd);
    fd = open(in, O_WRONLY | O_TRUNC);
    if (fd < 0) return 20;
    close(fd);
    return 0;
}
`

func TestPtraceRecordsAWriteThroughEverySyscallThatWrites(t *testing.T) {
	dir := t.TempDir()
	prog := compileC(t, dir, "writesyscalls", writeSyscallsCSource)
	names := []string{"write", "pwrite64", "writev", "pwritev", "pwritev2",
		"sendfile", "copy_file_range", "splice", "fd1", "mmap", "rdonly-trunc"}
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("content-read-first\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	argv := append(make([]string, 0, 2+len(names)), prog, in)
	for _, n := range names {
		p := filepath.Join(dir, n+".out")
		if err := os.WriteFile(p, []byte("existing content\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		argv = append(argv, p)
	}
	// A non-zero exit (a syscall under test failed, so the run proves
	// nothing) fails runPtraceOnly.
	rc := runPtraceOnly(t, dir, argv)
	for _, n := range names {
		p := filepath.Join(dir, n+".out")
		if !writeRecorded(rc, p) {
			t.Errorf("%s: no write recorded for %s; writes=%v", n, p, writtenPaths(rc))
		}
		// Beyond the open's own record, the syscall must have recorded its
		// write (mmap and O_RDONLY|O_TRUNC have only the open).
		if n != "mmap" && n != "rdonly-trunc" && writeRecords(rc, p) < 2 {
			t.Errorf("%s: only the open's write is recorded for %s, not the syscall's; writes=%v", n, p, writtenPaths(rc))
		}
	}
	if !writeRecorded(rc, in) {
		t.Errorf("a file read and then reopened O_WRONLY|O_TRUNC by the same process has no write; writes=%v", writtenPaths(rc))
	}
}

// Stdout and stderr that are not files are not writes to a file: a pipe, a
// terminal or /dev/null on fd 1 adds nothing to fileOps.writes, and a file
// that is only read is never recorded as written.
func TestPtraceRecordsNoWriteForStdioThatIsNotAFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("read only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	sh := copyExecutable(t, "sh", bin)
	cat := copyExecutable(t, "cat", bin)
	rc := runPtraceOnly(t, dir, []string{sh, "-c", cat + " in.txt | " + cat + " >/dev/null; " + cat + " in.txt 2>/dev/null >/dev/null"})
	for _, p := range writtenPaths(rc) {
		t.Errorf("unexpected write recorded: %q", p)
	}
}
