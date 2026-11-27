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
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// openat2TruncSource opens argv[1] with a read-only openat2 that asks for
// O_TRUNC, prints the errno it got (0: it ran), and on ENOSYS falls back to
// openat with the same flags, as a program written for a pre-5.6 kernel does.
const openat2TruncSource = `#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
struct how { unsigned long long flags, mode, resolve; };
int main(int argc, char **argv) {
    struct how h;
    memset(&h, 0, sizeof h);
    h.flags = O_RDONLY | O_TRUNC;
    long fd = syscall(SYS_openat2, AT_FDCWD, argv[1], &h, sizeof h);
    int e = fd < 0 ? errno : 0;
    printf("openat2=%d\n", e);
    if (e == ENOSYS) fd = openat(AT_FDCWD, argv[1], O_RDONLY | O_TRUNC);
    if (fd < 0) { perror("open"); return 1; }
    close((int)fd);
    return 0;
}
`

// #14151: openat2's O_CREAT and O_TRUNC are read from tracee memory a racing
// thread can rewrite, so ptrace cannot prove a read-only openat2 left the file
// alone. By default the tracer refuses openat2 with ENOSYS (the precedent of
// #15652 for io_uring), the program falls back to openat, whose flags are a
// register, and the truncation is a recorded write. Allowed, it runs.
func TestPtraceOpenat2IsRefusedByDefault(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "openat2trunc", openat2TruncSource)
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	run := func(t *testing.T) (*CommandRun, string) {
		t.Helper()
		ws := filepath.Join(t.TempDir(), "ws")
		if err := os.MkdirAll(ws, 0o777); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(ws, "target.txt")
		if err := os.WriteFile(target, []byte("content the open truncates\n"), 0o666); err != nil {
			t.Fatal(err)
		}
		makeTraceeWorkspaceAccessible(bin)
		makeChainTraversable(ws)
		rc, err := runIOChannelTraced(t, ws, []string{bin, target})
		if err != nil {
			t.Fatalf("attest: %v", err)
		}
		if rc.ExitCode != 0 {
			t.Fatalf("openat2trunc exit %d: %s", rc.ExitCode, rc.Stderr)
		}
		if st, err := os.Stat(target); err != nil || st.Size() != 0 {
			t.Fatalf("the open did not truncate %s (stat %v, err %v)", target, st, err)
		}
		if rc.Summary == nil {
			t.Fatal("no summary")
		}
		return rc, target
	}
	t.Run("deny-by-default", func(t *testing.T) {
		t.Setenv(EnvVarPtraceOpenat2, "")
		rc, target := run(t)
		if want := "openat2=" + strconv.Itoa(int(unix.ENOSYS)) + "\n"; rc.Stdout != want {
			t.Fatalf("openat2trunc printed %q, want %q (openat2 refused with ENOSYS)", rc.Stdout, want)
		}
		if d := rc.Summary.Diagnostics; d.PtraceOpenat2Refused != 1 {
			t.Errorf("ptraceOpenat2Refused = %d, want 1", d.PtraceOpenat2Refused)
		}
		if g, ok := openModeUnprovenGap(rc); ok || rc.Summary.Diagnostics.PtraceOpenat2Unproven != 0 {
			t.Errorf("deny: %s = %+v (present %v), ptraceOpenat2Unproven = %d; want neither", GapOpenModeUnproven, g, ok, rc.Summary.Diagnostics.PtraceOpenat2Unproven)
		}
		// The fallback openat carried O_TRUNC in a register: the truncation
		// is a recorded write.
		if !anyProcessWrote(rc.Processes, target) {
			t.Errorf("the truncating fallback open of %s is in no process's FileOps.Writes", target)
		}
	})
	t.Run("allowed-runs", func(t *testing.T) {
		// A kernel before 5.6 refuses openat2 untraced too: nothing to allow.
		if fd, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC}); err != nil {
			t.Skipf("openat2 unavailable on this kernel untraced: %v", err)
		} else {
			_ = unix.Close(fd)
		}
		t.Setenv(EnvVarPtraceOpenat2, "allow")
		rc, _ := run(t)
		if rc.Stdout != "openat2=0\n" {
			t.Fatalf("openat2trunc printed %q, want openat2=0 (allowed, it runs)", rc.Stdout)
		}
		if d := rc.Summary.Diagnostics; d.PtraceOpenat2Refused != 0 {
			t.Errorf("ptraceOpenat2Refused = %d under allow, want 0", d.PtraceOpenat2Refused)
		}
		// It ran read-only with O_TRUNC read from tracee memory: nothing
		// proves the truncation, so the run counts it and is incomplete.
		if d := rc.Summary.Diagnostics; d.PtraceOpenat2Unproven != 1 {
			t.Errorf("ptraceOpenat2Unproven = %d under allow, want 1", d.PtraceOpenat2Unproven)
		}
		if g, ok := openModeUnprovenGap(rc); !ok || g.Count != 1 || rc.Summary.Coverage.Complete {
			t.Errorf("%s = %+v (present %v), complete=%v: want count 1 and incomplete", GapOpenModeUnproven, g, ok, rc.Summary.Coverage.Complete)
		}
	})
}

func openModeUnprovenGap(rc *CommandRun) (TraceGap, bool) {
	if rc.Summary == nil || rc.Summary.Coverage == nil {
		return TraceGap{}, false
	}
	for _, g := range rc.Summary.Coverage.Gaps {
		if g.Kind == GapOpenModeUnproven {
			return g, true
		}
	}
	return TraceGap{}, false
}

// Only "allow" lets openat2 run; anything else, a typo included, refuses it.
func TestPtraceOpenat2DeniedUnlessAllowed(t *testing.T) {
	for v, want := range map[string]bool{"": true, "deny": true, " DENY ": true, "allow": false, "Allow": false, "alow": true, "0": true} {
		t.Setenv(EnvVarPtraceOpenat2, v)
		if got := ptraceOpenat2Denied(); got != want {
			t.Errorf("%s=%q: denied %v, want %v", EnvVarPtraceOpenat2, v, got, want)
		}
	}
}

func anyProcessWrote(procs []ProcessInfo, path string) bool {
	for _, p := range procs {
		if p.FileOps == nil {
			continue
		}
		for _, w := range p.FileOps.Writes {
			if w.Path == path {
				return true
			}
		}
	}
	return false
}

// A refusal the tracer cannot enforce (register writes refused: here a pid
// this process does not trace) never lets the openat2 run under deny: the
// task is killed at its entry stop and the stop is counted lost. One whose
// ENOSYS cannot be written is counted lost, never refused.
func TestAnOpenat2RefusalThatCannotBeWrittenIsCountedLost(t *testing.T) {
	var regs unix.PtraceRegs
	pid := os.Getpid() // not a tracee: every register write fails
	var killed []int
	orig := openat2Kill
	openat2Kill = func(pid int) error { killed = append(killed, pid); return nil }
	t.Cleanup(func() { openat2Kill = orig })
	p := &ptraceContext{denyOpenat2: true}
	if !p.openat2Entry(pid, regs) {
		t.Fatal("an openat2 whose skip could not be written was handed on to run")
	}
	if len(killed) != 1 || killed[0] != pid || p.syscallStopsLost != 1 || p.openat2Skipped[pid] {
		t.Errorf("entry: killed=%v lost=%d skipped=%v, want [%d], 1 and false", killed, p.syscallStopsLost, p.openat2Skipped[pid], pid)
	}
	p = &ptraceContext{denyOpenat2: true, openat2Skipped: map[int]bool{pid: true}}
	if !p.openat2Exit(pid, regs) {
		t.Fatal("the exit stop of a skipped openat2 was not taken as one")
	}
	if p.openat2RefusedCount != 0 || p.syscallStopsLost != 1 {
		t.Errorf("exit: refused=%d lost=%d, want 0 and 1 (the tracee never saw ENOSYS)", p.openat2RefusedCount, p.syscallStopsLost)
	}
}

// A skipped openat2 whose exit stop could not be read is consumed there, so
// the task's next syscall is never answered ENOSYS in its place.
func TestALostOpenat2ExitLeavesNoPendingRefusal(t *testing.T) {
	p := &ptraceContext{denyOpenat2: true, openat2Skipped: map[int]bool{42: true}}
	p.lostStop(42, true, true)
	if p.openat2Skipped[42] {
		t.Error("a lost openat2 exit left the refusal pending for the next syscall")
	}
}
