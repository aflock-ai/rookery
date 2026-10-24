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
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// syscallStopStressCSource is threaded, forks, takes signals that interrupt
// and restart syscalls (SA_RESTART reads, nanosleep's restart_syscall after an
// ignored SIGCHLD), spawns through vfork, and finally execs from a non-leader
// thread. Every one of those is a way for a tracer that alternates entry and
// exit itself to lose its place. Argv: <self> [final].
const syscallStopStressCSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t hits;
static void on_sig(int s) { (void)s; hits++; }
static const char *self;

static void *worker(void *arg) {
    (void)arg;
    char buf[64];
    for (int i = 0; i < 200; i++) {
        int fd = open(self, O_RDONLY);
        if (fd >= 0) { if (read(fd, buf, sizeof buf) < 0) {} close(fd); }
        struct timespec ts = {0, 200000};
        nanosleep(&ts, NULL);
        if (i % 8 == 0) {
            pid_t c = fork();
            if (c == 0) {
                /* File activity in a forked child before any exec: its
                   first syscall stops must be read as entries. */
                char path[4096];
                snprintf(path, sizeof path, "%s.child", self);
                int f = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
                if (f < 0 || write(f, "x", 1) < 0) _exit(1);
                _exit(0);
            }
            if (c > 0) waitpid(c, NULL, 0);
        }
        if (i % 10 == 0) pthread_kill(pthread_self(), SIGUSR1);
    }
    return NULL;
}

static void *execer(void *arg) {
    (void)arg;
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &off, NULL);
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGALRM);
    sigaddset(&m, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    char *argv[] = {(char *)self, "final", NULL};
    execv(self, argv);
    return (void *)1;
}

int main(int argc, char **argv) {
    self = argv[0];
    if (argc > 1 && strcmp(argv[1], "final") == 0) {
        char b[16];
        int fd = open(self, O_RDONLY);
        if (fd < 0 || read(fd, b, sizeof b) < 0) return 4;
        close(fd);
        return 0;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigaction(SIGUSR1, &sa, NULL);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval it = {{0, 300}, {0, 300}};
    setitimer(ITIMER_REAL, &it, NULL);

    int p[2];
    if (pipe(p) != 0) return 2;
    pid_t w = fork();
    if (w == 0) {
        struct timespec ts = {0, 5000000};
        nanosleep(&ts, NULL);
        if (write(p[1], "y", 1) < 0) {}
        _exit(0);
    }
    char c;
    if (read(p[0], &c, 1) != 1) return 2;
    waitpid(w, NULL, 0);
    if (system("true") != 0) return 3;

    pthread_t t[4];
    for (long i = 0; i < 4; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    pthread_t e;
    pthread_create(&e, NULL, execer, NULL);
    for (;;) pause();
}
`

// On every kernel, force the tracer to alternate entry and exit itself and
// hold each verdict against what the kernel knows: its own report at 5.3 and
// later (PTRACE_EVENTMSG_SYSCALL_ENTRY/EXIT), and, on amd64, the -ENOSYS the
// entry path leaves in rax. Bookkeeping tests prove the code does what it was
// written to do; this proves the alternation holds on a real kernel through
// threads, forks, signals, syscall restarts and an exec from a thread.
func TestTrackedSyscallStopsAgreeWithTheKernel(t *testing.T) {
	dir := t.TempDir()
	prog := compileCWithFlags(t, dir, "stopstress", syscallStopStressCSource, []string{"-pthread"})
	makeChainTraversable(dir)
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	var byMessage, byRegs, entries int
	var disagree []string
	firstStop := map[int]bool{} // pid -> its first tracked verdict
	prev := syscallStopAudit
	syscallStopAudit = func(pid int, trackedEntry bool) {
		if trackedEntry {
			entries++
		}
		if _, seen := firstStop[pid]; !seen {
			firstStop[pid] = trackedEntry
		}
		if msg, err := unix.PtraceGetEventMsg(pid); err == nil &&
			(msg == unix.PTRACE_EVENTMSG_SYSCALL_ENTRY || msg == unix.PTRACE_EVENTMSG_SYSCALL_EXIT) {
			byMessage++
			if kernelEntry := msg == unix.PTRACE_EVENTMSG_SYSCALL_ENTRY; kernelEntry != trackedEntry && len(disagree) < 20 {
				disagree = append(disagree, fmt.Sprintf("pid %d: tracked entry=%v, kernel message %d", pid, trackedEntry, msg))
			}
		}
		var regs unix.PtraceRegs
		if unix.PtraceGetRegs(pid, &regs) != nil {
			return
		}
		// rax is -ENOSYS at every entry; at an exit it is the return value,
		// -ENOSYS only for a syscall the kernel does not have. So only an
		// entry verdict can be checked strictly, and a parity flip turns
		// every later "entry" into an exit.
		if atEntry, known := syscallEntryByRegs(regs); known && trackedEntry {
			byRegs++
			if !atEntry && len(disagree) < 20 {
				disagree = append(disagree, fmt.Sprintf("pid %d: tracked entry, but the registers hold a return value", pid))
			}
		}
	}
	t.Cleanup(func() { syscallStopAudit = prev })

	rc, err := runAutoTraced(t, dir, []string{prog})
	if err != nil {
		t.Fatalf("traced stress run: %v", err)
	}
	if len(disagree) > 0 {
		t.Fatalf("tracked classification disagreed with the kernel (%d checked by message, %d entries by registers):\n%s",
			byMessage, byRegs, strings.Join(disagree, "\n"))
	}
	if byMessage == 0 && byRegs == 0 {
		t.Skip("no kernel oracle on this host: neither the 5.3+ event message nor amd64 registers")
	}
	if entries < 1000 {
		t.Fatalf("only %d syscall entries seen; the workload did not run under the tracer", entries)
	}
	// Every task's first syscall stop, the root's, each thread's and each
	// forked child's, is an entry: copy_process clears TIF_SYSCALL_TRACE, so
	// a new task gets no exit stop for the clone/fork that created it. The
	// kernel checks above hold each of these against the kernel too.
	for pid, entry := range firstStop {
		if !entry {
			t.Errorf("pid %d: first tracked syscall stop was read as an exit", pid)
		}
	}
	// 1 root + 4 threads + 1 pipe writer + system()'s child and shell + 4x25 forks.
	if len(firstStop) < 100 {
		t.Fatalf("only %d tasks reached a syscall stop; the forked children were not traced", len(firstStop))
	}
	childOut := prog + ".child"
	wrote := false
	for _, p := range rc.Processes {
		if p.FileOps != nil {
			for _, w := range p.FileOps.Writes {
				wrote = wrote || w.Path == childOut
			}
		}
	}
	if !wrote {
		t.Errorf("no forked child's write of %s was recorded", childOut)
	}
	if rc.ptraceSyscallStopsLost != 0 {
		t.Fatalf("%d syscall stops lost", rc.ptraceSyscallStopsLost)
	}
	t.Logf("%d tasks, %d entries; %d stops checked against the kernel's message, %d entries against registers", len(firstStop), entries, byMessage, byRegs)
}
