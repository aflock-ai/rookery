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
	"strings"
	"testing"
)

// untracedCloneSource makes one child with argv[1]'s call and waits for it:
// "clone" and "clone3" pass CLONE_UNTRACED, "fork" is the control. The child
// shares no memory, so it runs on its copy of the stack, like a fork.
const untracedCloneSource = `#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef CLONE_UNTRACED
#define CLONE_UNTRACED 0x00800000
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
struct args3 { uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls; };
int main(int argc, char **argv) {
    long pid;
    if (strcmp(argv[1], "clone") == 0) {
        pid = syscall(SYS_clone, CLONE_UNTRACED | SIGCHLD, 0, 0, 0, 0);
    } else if (strcmp(argv[1], "clone3") == 0) {
        struct args3 a = { .flags = CLONE_UNTRACED, .exit_signal = SIGCHLD };
        pid = syscall(SYS_clone3, &a, sizeof a);
    } else {
        pid = fork();
    }
    if (pid < 0) { perror(argv[1]); return 77; }
    if (pid == 0) { _exit(0); }
    int st;
    if (waitpid((pid_t)pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) { return 1; }
    return 0;
}
`

// vforkKillSource: a traced caller makes a child with
// CLONE_UNTRACED|CLONE_VFORK by argv[1]'s call ("clone" or "clone3") and
// waits inside it, as vfork does, and the untraced child SIGKILLs the caller
// there. The caller dies with no clone exit stop and no ptrace event. The
// traced root, the supervisor, sees the kill it expects and exits 0.
const vforkKillSource = `#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef CLONE_UNTRACED
#define CLONE_UNTRACED 0x00800000
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x00004000
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
struct args3 { uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls; };
static void caller(const char *call) {
    long pid;
    if (strcmp(call, "clone3") == 0) {
        struct args3 a = { .flags = CLONE_UNTRACED | CLONE_VFORK, .exit_signal = SIGCHLD };
        pid = syscall(SYS_clone3, &a, sizeof a);
    } else {
        pid = syscall(SYS_clone, CLONE_UNTRACED | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0);
    }
    if (pid < 0) { perror(call); _exit(77); }
    if (pid == 0) { kill(getppid(), SIGKILL); _exit(0); }
    _exit(2); /* the child's kill did not land inside the call */
}
int main(int argc, char **argv) {
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }
    if (pid == 0) { caller(argv[1]); }
    int st;
    if (waitpid(pid, &st, 0) != pid) { return 1; }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) { return 77; }
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) { return 1; }
    return 0;
}
`

// TestPtraceCountsCloneCallerKilledInsideTheCall: the caller of a
// CLONE_UNTRACED|CLONE_VFORK clone is SIGKILLed by its child while it waits
// in the call, so no exit stop ever reports the call's return. The clone
// left unresolved when the caller is reaped is still counted as
// descendants-unobserved, and the supervisor's clean exit does not hide it.
func TestPtraceCountsCloneCallerKilledInsideTheCall(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "vforkkill", vforkKillSource)
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	for _, call := range []string{"clone", "clone3"} {
		t.Run(call, func(t *testing.T) {
			ws := t.TempDir()
			makeTraceeWorkspaceAccessible(bin)
			makeChainTraversable(ws)
			rc, err := runIOChannelTraced(t, ws, []string{bin, call})
			if err != nil {
				t.Fatalf("attest: %v", err)
			}
			if rc.ExitCode == 77 {
				t.Skipf("%s unavailable on this kernel: %s", call, firstLine(rc.Stderr))
			}
			if rc.ExitCode != 0 {
				t.Fatalf("helper exit %d: %s", rc.ExitCode, rc.Stderr)
			}
			if rc.Summary == nil || rc.Summary.Coverage == nil {
				t.Fatal("no summary coverage")
			}
			if got := rc.Summary.Diagnostics.PtraceClonesUntraced; got != 1 {
				t.Errorf("ptraceClonesUntraced = %d, want 1", got)
			}
			if rc.Summary.Coverage.Complete {
				t.Error("coverage complete with an untraced child")
			}
		})
	}
}

// TestUnresolvedCloneIsCountedWhenTheTaskEnds: a clone entry with no event
// and no exit stop is counted once when its task is reaped, replaced by an
// exec, or still open at the trace's end; one resolved by an event is not.
func TestUnresolvedCloneIsCountedWhenTheTaskEnds(t *testing.T) {
	p := &ptraceContext{}

	p.noteCloneEntry(10)
	p.markReaped(10)
	if p.clonesUntraced != 1 {
		t.Fatalf("reaped inside clone: clonesUntraced = %d, want 1", p.clonesUntraced)
	}
	p.markReaped(10)
	if p.clonesUntraced != 1 {
		t.Fatalf("reaped twice: clonesUntraced = %d, want 1", p.clonesUntraced)
	}

	p.noteCloneEntry(11)
	delete(p.clonesInFlight, 11) // the fork, vfork or clone event stop
	p.markReaped(11)
	if p.clonesUntraced != 1 {
		t.Fatalf("traced child: clonesUntraced = %d, want 1", p.clonesUntraced)
	}

	p.noteCloneEntry(12)
	p.resolveCloneInFlight(12) // the old leader replaced by a sibling's exec
	p.noteCloneEntry(13)       // the root, never reaped by the loop
	p.drainClonesInFlight()
	if p.clonesUntraced != 3 {
		t.Fatalf("exec and trace end: clonesUntraced = %d, want 3", p.clonesUntraced)
	}
	if len(p.clonesInFlight) != 0 {
		t.Fatalf("clonesInFlight = %v, want empty", p.clonesInFlight)
	}
}

// TestPtraceCountsEveryUntracedClone: a child made with CLONE_UNTRACED, by
// clone or by clone3, runs outside the trace and is counted as
// descendants-unobserved; a plain fork is not.
func TestPtraceCountsEveryUntracedClone(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "untracedclone", untracedCloneSource)
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	for _, tc := range []struct {
		call string
		want uint64
	}{{"clone", 1}, {"clone3", 1}, {"fork", 0}} {
		t.Run(tc.call, func(t *testing.T) {
			ws := t.TempDir()
			makeTraceeWorkspaceAccessible(bin)
			makeChainTraversable(ws)
			rc, err := runIOChannelTraced(t, ws, []string{bin, tc.call})
			if err != nil {
				t.Fatalf("attest: %v", err)
			}
			if rc.ExitCode == 77 {
				t.Skipf("%s unavailable on this kernel: %s", tc.call, firstLine(rc.Stderr))
			}
			if rc.ExitCode != 0 {
				t.Fatalf("helper exit %d: %s", rc.ExitCode, rc.Stderr)
			}
			if rc.Summary == nil || rc.Summary.Coverage == nil {
				t.Fatal("no summary coverage")
			}
			if got := rc.Summary.Diagnostics.PtraceClonesUntraced; got != tc.want {
				t.Errorf("ptraceClonesUntraced = %d, want %d", got, tc.want)
			}
			var gaps []string
			for _, g := range rc.Summary.Coverage.Gaps {
				gaps = append(gaps, g.Kind)
			}
			if has := strings.Contains(strings.Join(gaps, ","), GapDescendantsUnobserved); has != (tc.want > 0) {
				t.Errorf("gaps %v: %s present = %v, want %v", gaps, GapDescendantsUnobserved, has, tc.want > 0)
			}
			if tc.want > 0 && rc.Summary.Coverage.Complete {
				t.Error("coverage complete with an untraced child")
			}
		})
	}
}
