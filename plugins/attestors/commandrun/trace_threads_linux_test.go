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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// #13338 (Adobe F26): in a ptrace-traced Maven build 124 of 135 recorded
// "processes" were JVM threads with no program and parent pid 0, and every
// file Maven wrote was filed under one of them, so a writer allowlist by
// program could not name Maven's own writes. eBPF named the thread's comm but
// still filed each thread as its own process. A thread's activity belongs to
// its thread group, the process that carries the program, command line and
// parent.

// threadedIOCSource does all its file I/O from worker threads and none from
// the main thread, which exits 3 after the workers exited 0. Argv: <self>
// <in> <out>.
const threadedIOCSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static const char *in_path, *out_path;

static void *reader(void *arg) {
    (void)arg;
    char buf[64];
    int fd = open(in_path, O_RDONLY);
    if (fd < 0 || read(fd, buf, sizeof buf) < 0) return (void *)1;
    close(fd);
    return NULL;
}

static void *writer(void *arg) {
    (void)arg;
    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "threaded", 8) != 8) return (void *)1;
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    in_path = argv[1];
    out_path = argv[2];
    pthread_t r, w;
    void *rr, *wr;
    if (pthread_create(&r, NULL, reader, NULL) != 0) return 4;
    if (pthread_join(r, &rr) != 0 || rr != NULL) return 5;
    if (pthread_create(&w, NULL, writer, NULL) != 0) return 6;
    if (pthread_join(w, &wr) != 0 || wr != NULL) return 7;
    return 3;
}
`

func threadedFixture(t *testing.T) (dir, prog, in, out string) {
	t.Helper()
	dir = t.TempDir()
	prog = compileCWithFlags(t, dir, "threadedio", threadedIOCSource, []string{"-pthread"})
	makeChainTraversable(dir)
	in = filepath.Join(dir, "in.txt")
	out = filepath.Join(dir, "out.txt")
	if err := os.WriteFile(in, []byte("read by a thread\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, prog, in, out
}

func assertThreadsFiledUnderProcess(t *testing.T, procs []ProcessInfo, prog, in, out string, perChildExit bool) {
	t.Helper()
	var progRec *ProcessInfo
	for i := range procs {
		p := &procs[i]
		if filepath.Base(p.Program) == filepath.Base(prog) {
			progRec = p
			continue
		}
		if p.Program == "" {
			t.Errorf("record pid=%d ppid=%d comm=%q has no program: a thread recorded as a process (opened=%v)",
				p.ProcessID, p.ParentPID, p.Comm, keysOf(p.OpenedFiles))
		}
	}
	if progRec == nil {
		t.Fatalf("no record for %s:\n%s", prog, summarizeProcessTree(procs))
	}
	if progRec.ParentPID == 0 {
		t.Errorf("%s recorded with parent pid 0", prog)
	}
	if _, ok := progRec.OpenedFiles[in]; !ok {
		t.Errorf("the worker thread's read of %s is not filed under %s; opened=%v\n%s",
			in, prog, keysOf(progRec.OpenedFiles), summarizeProcessTree(procs))
	}
	wrote := false
	if progRec.FileOps != nil {
		for _, w := range progRec.FileOps.Writes {
			wrote = wrote || w.Path == out
		}
	}
	if !wrote {
		t.Errorf("the worker thread's write of %s is not filed under %s\n%s", out, prog, summarizeProcessTree(procs))
	}
	if perChildExit && progRec.ExitCode != 3 {
		t.Errorf("%s exit code = %d, want 3: a thread's exit was taken for the process's", prog, progRec.ExitCode)
	}
}

func TestPtraceFilesThreadIOAndExitUnderItsProcess(t *testing.T) {
	dir, prog, in, out := threadedFixture(t)
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	sh := copyExecutable(t, "sh", filepath.Join(dir, "bin"))
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", strings.Join([]string{prog, in, out}, " ") + "; exit 0"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != traceModePtrace.String() {
		t.Fatalf("backend = %q, want ptrace", rc.resolvedTraceBackend)
	}
	assertThreadsFiledUnderProcess(t, rc.Processes, prog, in, out, true)
}

func TestEBPFFilesThreadActivityUnderItsProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	_, prog, in, out := threadedFixture(t)
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", strings.Join([]string{prog, in, out}, " ") + "; exit 0"})
	assertThreadsFiledUnderProcess(t, rc.Processes, prog, in, out, false) // the eBPF backend records only the root's exit code
}

// unsharedFdTableCSource: the leader opens A for writing; a worker thread
// unshares its fd table (keeping its tgid), closes its copy of that fd and
// opens B, which takes the same fd number; after the worker exits, the
// leader writes through its fd, which still names A. Argv: <self> <A> <B>.
const unsharedFdTableCSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

static const char *b_path;
static int fd_a;

static void *worker(void *arg) {
    (void)arg;
    if (unshare(CLONE_FILES) != 0) return (void *)1;
    close(fd_a);
    int fd = open(b_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd != fd_a) return (void *)2;
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    b_path = argv[2];
    fd_a = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd_a < 0) return 3;
    pthread_t w;
    void *wr;
    if (pthread_create(&w, NULL, worker, NULL) != 0) return 4;
    if (pthread_join(w, &wr) != 0 || wr != NULL) return 5;
    if (write(fd_a, "leader", 6) != 6) return 6;
    return 0;
}
`

// A tgid does not name an fd table: the leader's write must be bound to the
// file the LEADER's descriptor names, never to the file a thread with an
// unshared table opened under the same number (#13338 review).
func assertLeaderWriteBoundToItsOwnFile(t *testing.T, procs []ProcessInfo, a, b string) {
	t.Helper()
	wroteA := false
	for i := range procs {
		if procs[i].FileOps == nil {
			continue
		}
		for _, w := range procs[i].FileOps.Writes {
			if w.Bytes == 0 {
				continue // an open's write intent, not the write
			}
			if w.Path == b {
				t.Errorf("the leader's write through its fd for %s was recorded as a write to %s, the file a thread with an unshared fd table opened under the same number", a, b)
			}
			wroteA = wroteA || w.Path == a
		}
	}
	if !wroteA {
		t.Errorf("the leader's write to %s is not recorded\n%s", a, summarizeProcessTree(procs))
	}
}

func unsharedFdFixture(t *testing.T) (dir, prog, a, b string) {
	t.Helper()
	requireUnshareFiles(t)
	dir = t.TempDir()
	prog = compileCWithFlags(t, dir, "unsharedfd", unsharedFdTableCSource, []string{"-pthread"})
	makeChainTraversable(dir)
	return dir, prog, filepath.Join(dir, "a.out"), filepath.Join(dir, "b.out")
}

func TestPtraceBindsAWriteToTheWritersFdTable(t *testing.T) {
	dir, prog, a, b := unsharedFdFixture(t)
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	rc, err := runAutoTraced(t, dir, []string{prog, a, b})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	assertLeaderWriteBoundToItsOwnFile(t, rc.Processes, a, b)
}

func TestEBPFBindsAWriteToTheWritersFdTable(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	_, prog, a, b := unsharedFdFixture(t)
	rc := runUnderEBPFRun(t, []string{prog, a, b})
	assertLeaderWriteBoundToItsOwnFile(t, rc.Processes, a, b)
}

// requireUnshareFiles skips when this host refuses unshare(CLONE_FILES), as
// Docker's default seccomp profile does without CAP_SYS_ADMIN: the fixture's
// worker thread could not get its own fd table, and the tracee would exit 5
// before the tracer had anything to decide. The probe runs on a locked thread
// that is never unlocked, so its unshared table dies with it. Never on the
// thread-group leader: Go does not end that thread, so its table would stay
// unshared for the rest of the binary, and every later read of
// /proc/<pid>/fd would miss what the test opened after it (#17144). A probe
// that lands there holds it, so the next one gets another thread.
func requireUnshareFiles(t *testing.T) {
	t.Helper()
	errc := make(chan error, 1)
	onLeader := errors.New("on the leader")
	release := make(chan struct{})
	defer close(release)
	err := onLeader
	for attempt := 0; attempt < 2 && errors.Is(err, onLeader); attempt++ {
		go func() {
			runtime.LockOSThread()
			if unix.Gettid() == unix.Getpid() {
				errc <- onLeader
				<-release
				runtime.UnlockOSThread() // untouched: the scheduler may have it back
				return
			}
			errc <- unix.Unshare(unix.CLONE_FILES)
		}()
		err = <-errc
	}
	if errors.Is(err, onLeader) {
		t.Fatal("no thread other than the leader to probe unshare(CLONE_FILES) on")
	}
	if err != nil {
		var errno unix.Errno
		_ = errors.As(err, &errno)
		t.Skipf("unshare(CLONE_FILES) is refused here (errno %d, %v; a default container seccomp profile refuses it), so a thread with its own fd table cannot be built: this is not a pass", int(errno), err)
	}
}

// requireUnshareFiles must never unshare the thread-group leader's table. Go
// does not end the leader when a goroutine exits locked to it, so the copy
// would last the rest of the binary, and /proc/<pid>/fd (the leader's table)
// would miss every descriptor opened after it: the peer lookups, the
// tracer's pins and the exe digests of every later test (#17144).
func TestRequireUnshareFilesLeavesTheLeadersTableShared(t *testing.T) {
	for i := 0; i < 200; i++ {
		requireUnshareFiles(t)
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd))
		_ = unix.Close(fd)
		if err != nil {
			t.Fatalf("probe %d: a descriptor opened after it is not in the leader's table: %v", i, err)
		}
	}
}
