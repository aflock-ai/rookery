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
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// clone3ThreadsSource starts a thread and spawns a child the ordinary ways,
// which glibc 2.34 and later make with clone3, and with "userns" as argv[1]
// makes one raw clone3 that asks for a new user namespace (whether or not the
// kernel grants it: the tracer records the attempt).
const clone3ThreadsSource = `
#define _GNU_SOURCE
#include <linux/sched.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static void *nothing(void *a) { return a; }
int main(int argc, char **argv) {
    pthread_t t;
    pid_t pid;
    int st = 0;
    if (pthread_create(&t, NULL, nothing, NULL) != 0 || pthread_join(t, NULL) != 0) return 3;
    char *args[] = {"true", NULL};
    if (posix_spawn(&pid, "/bin/true", NULL, NULL, args, environ) != 0) return 4;
    if (waitpid(pid, &st, 0) != pid) return 5;
    if (argc > 1 && strcmp(argv[1], "userns") == 0) {
        struct clone_args a;
        memset(&a, 0, sizeof a);
        a.flags = CLONE_NEWUSER;
        a.exit_signal = SIGCHLD;
        long c = syscall(SYS_clone3, &a, sizeof a);
        if (c == 0) _exit(0);
        if (c > 0) waitpid((pid_t)c, &st, 0);
    }
    return 0;
}
`

// clone3 takes a pointer to struct clone_args, not flags. Read as flags, the
// pointer's bits were recorded as namespace flags: every thread and every
// spawned child of a glibc 2.34+ program drew a "clone with namespace flags
// ... potential container escape" event in signed evidence. The flags are the
// struct's first field: an ordinary thread or child draws no such event, and
// a clone3 that does ask for a namespace draws exactly its own.
func TestClone3NamespaceFlagsAreReadFromItsStruct(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skipf("no C compiler (cc) on this machine: %v", err)
	}
	bin := compileCWithFlags(t, t.TempDir(), "clone3threads", clone3ThreadsSource, []string{"-pthread"})
	makeTraceeWorkspaceAccessible(bin)
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	namespaceEvents := func(t *testing.T, argv ...string) []string {
		t.Helper()
		ws := t.TempDir()
		makeChainTraversable(ws)
		rc, err := runIOChannelTraced(t, ws, argv)
		if err != nil {
			t.Fatalf("attest: %v", err)
		}
		if rc.ExitCode != 0 {
			t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
		}
		var events []string
		for _, pi := range rc.Processes {
			for _, e := range pi.SyscallEvents {
				if e.Syscall == "clone" && strings.Contains(e.Detail, "namespace flags") {
					events = append(events, e.Detail)
				}
			}
		}
		return events
	}
	t.Run("ordinary threads and children", func(t *testing.T) {
		if got := namespaceEvents(t, bin); len(got) != 0 {
			t.Fatalf("pthread_create and posix_spawn drew namespace events: %q", got)
		}
	})
	t.Run("a clone3 that asks for a user namespace", func(t *testing.T) {
		got := namespaceEvents(t, bin, "userns")
		if len(got) != 1 || !strings.HasPrefix(got[0], "clone with namespace flags: CLONE_NEWUSER —") {
			t.Fatalf("namespace events = %q, want exactly one, naming CLONE_NEWUSER alone", got)
		}
	})
}

// A clone3 whose struct the tracer cannot read has unknown flags: no
// namespace event is made up for it, and the record says its flags are not
// known.
func TestClone3WithUnreadableArgsGuessesNoNamespace(t *testing.T) {
	p := newDigestTestContext(t)
	const pid = 1 << 22 // above pid_max's default: no such process, so nothing can be read
	flags, known := p.cloneFlagsAtEntry(pid, unix.SYS_CLONE3, []uintptr{0x1000, 88})
	if known {
		t.Fatalf("flags %#x reported known for a struct that cannot be read", flags)
	}
	// A size the kernel refuses asks for nothing, whatever lies at the
	// pointer: here this process's own readable bytes, all ones.
	ones := [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for _, size := range []uintptr{0, 8, 63} {
		flags, known = p.cloneFlagsAtEntry(os.Getpid(), unix.SYS_CLONE3, []uintptr{uintptr(unsafe.Pointer(&ones[0])), size})
		if !known || flags != 0 {
			t.Fatalf("size %d: flags %#x, known %v; want no flags: the kernel refuses the call", size, flags, known)
		}
	}
	if flags, known = p.cloneFlagsAtEntry(os.Getpid(), unix.SYS_CLONE3, []uintptr{uintptr(unsafe.Pointer(&ones[0])), 64}); !known || flags != ^uint64(0) {
		t.Fatalf("a readable struct of the first version: flags %#x, known %v", flags, known)
	}
	flags, known = p.cloneFlagsAtEntry(pid, unix.SYS_CLONE, []uintptr{0x10000000, 0})
	if !known || flags != 0x10000000 {
		t.Fatalf("clone's flags are its first argument: got %#x, known %v", flags, known)
	}
}
