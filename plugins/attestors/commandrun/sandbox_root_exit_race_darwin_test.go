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

//go:build darwin

package commandrun

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// #13308: three live trace tests failed mints on a loaded Mac worker with
// "the root's session id could not be read (no such process)". trace() asked
// the root for its session after Start, and a command that finishes first is a
// zombie by then: getsid on a zombie is ESRCH, while kern.proc.pid still
// returns its row, so every other start-time read succeeded and only this one
// refused. The scheduler decided the outcome. Here the root is made to exit
// before trace() runs, every time, and the run must attest.
func TestTraceOfARootThatExitedBeforeTraceBeganAttests(t *testing.T) {
	// Not parallel: afterTraceeStart is package state, and a sequential test
	// never overlaps a parallel one, so no other trace sees the hook.
	prev := afterTraceeStart
	t.Cleanup(func() { afterTraceeStart = prev })
	sawZombie := false
	// The bound is generous on purpose: it is a precondition wait that returns
	// the moment the root is a zombie, and on a CPU-starved host a shell
	// running /usr/bin/true took longer than 5s to get there (#13320).
	afterTraceeStart = func() { sawZombie = awaitZombieGroupLeaderChild(canaryTimeout) }

	script := writeScript(t, "#!/bin/sh\n/usr/bin/true\n")
	rc, err := traceScript(t, []string{"/bin/sh", script})
	if !sawZombie {
		t.Fatal("the traced root never exited before trace() began; the race this test pins was not set up")
	}
	if err != nil {
		t.Fatalf("a command that exited before trace() began was refused: %v", err)
	}
	requireExecsRecordedOrDeclared(t, rc, "/usr/bin/true")
}

// awaitZombieGroupLeaderChild waits until a child of this process that leads
// its own process group (the traced root: configureProcessReaping sets
// Setpgid, and nothing else this package starts does) has exited and is
// still unreaped.
func awaitZombieGroupLeaderChild(limit time.Duration) bool {
	self := os.Getpid()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
		if err != nil {
			continue
		}
		for i := range kps {
			kp := &kps[i]
			if int(kp.Eproc.Ppid) == self && kp.Proc.P_pid == kp.Eproc.Pgid && kp.Proc.P_stat == darwinStatZombie {
				return true
			}
		}
	}
	return false
}

// The root's session is now the one it was born into, read from cilock before
// the fork. The root can still leave it: setsid works once it has stepped out
// of its own group, and names the new session after the root's pid. A
// detached child that keeps THAT session hangs off launchd once the root is
// gone, and the sweep must still find it, whenever the root moved.
func TestSweepMatchesBothSessionsTheRootCanBeIn(t *testing.T) {
	t.Parallel()
	const rootPid, rootPgid, inherited = 100, 100, 7
	root := procFacts{ppid: 50, pgid: rootPgid, startSec: 1000, ok: true}
	facts := map[int]procFacts{rootPid: root}
	row := func(pid int) kinfoFacts {
		return kinfoFacts{pid: pid, facts: procFacts{ppid: launchdPid, pgid: pid, startSec: 1001, ok: true}, uid: 501, comm: "sleep"}
	}
	table := []kinfoFacts{{pid: rootPid, facts: root, uid: 501, comm: "sh"}, row(300), row(400), row(500)}
	sids := map[int]int{300: inherited, 400: rootPid, 500: 9000}
	got := sweepUnobservedDescendants(rootPid, rootPgid, inherited, 501, root, facts, map[int]string{rootPid: "sh"}, table,
		func(pid int) (int, error) { return sids[pid], nil })
	if len(got) != 2 || !got[300].ok || !got[400].ok {
		t.Fatalf("sweep = %v, want 300 (kept the inherited session) and 400 (kept the session the root opened), not 500", got)
	}
}

// The churn half of #13308: TestTraceUnderForeignChurnRefusesOnlyOnUndecidedStrangers
// failed on "2 process(es) appeared after the command's exit was swept". The
// churn's detached sleeps share the test binary's session, so the late sweep
// rightly cannot rule them out and refuses. The refusal stays. What was wrong
// is that it carried no cause, though it rested only on processes no kernel
// edge ties to the build, so it read as a refusal about the command itself.
// A late row whose parent is a proven member is the build's, and its refusal
// must not carry the undecided cause.
func TestLateRefusalNamesItsCause(t *testing.T) {
	const rootPid, rootPgid, rootSid = 100, 100, 7
	const member, late = 150, 4242
	root := procFacts{ppid: 50, pgid: rootPgid, startSec: 1000, ok: true}
	memberFacts := procFacts{ppid: rootPid, pgid: 151, startSec: 1001, ok: true}
	for _, tc := range []struct {
		name          string
		lateFacts     procFacts
		wantUndecided bool
	}{
		{"kept the root's session, parent gone", procFacts{ppid: launchdPid, pgid: 900, startSec: 1002, ok: true}, true},
		{"forked by a proven member", procFacts{ppid: member, pgid: 901, startSec: 1002, ok: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &sandboxSession{
				facts:      map[int]procFacts{rootPid: root, member: memberFacts},
				pinned:     map[imageIdentity]pinnedImage{},
				canaryPIDs: map[int]procFacts{},
				ourPids:    map[int]bool{},
				rootPid:    rootPid,
				rootFacts:  root,
				rootUID:    501,
			}
			table := []kinfoFacts{
				{pid: rootPid, facts: root, uid: 501, comm: "sh"},
				{pid: late, facts: tc.lateFacts, uid: 501, noTTY: true, comm: "sleep"},
			}
			saved := readKinfo
			t.Cleanup(func() { readKinfo = saved })
			readKinfo = func(pid int) (*unix.KinfoProc, error) {
				if pid != late {
					return nil, nil // gone
				}
				var kp unix.KinfoProc
				kp.Proc.P_starttime.Sec = tc.lateFacts.startSec
				return &kp, nil
			}
			err := refuseLateDescendants(rootPid, rootPgid, rootSid, sess,
				func() ([]kinfoFacts, error) { return table, nil }, func(int) (int, error) { return rootSid, nil })
			if !errors.Is(err, ErrNotAttestable) || !strings.Contains(err.Error(), "4242") {
				t.Fatalf("a live late descendant must still refuse, naming it: %v", err)
			}
			if errors.Is(err, ErrUndecidedStrangers) != tc.wantUndecided {
				t.Fatalf("undecided-strangers cause = %v, want %v: %v", !tc.wantUndecided, tc.wantUndecided, err)
			}
		})
	}
}

func TestUndecidedUnlessProvenFollowsKernelEdgesOnly(t *testing.T) {
	t.Parallel()
	members := map[int]bool{100: true, 150: true}
	swept := map[int]procFacts{
		300: {ppid: 150, ok: true}, // forked by a member
		301: {ppid: 300, ok: true}, // behind a swept descendant of a member
		400: {ppid: launchdPid, ok: true},
		401: {ppid: 400, ok: true}, // behind an undecided row: still undecided
		402: {ppid: 150},           // no kernel facts: no edge
	}
	for _, tc := range []struct {
		pids          []int
		wantUndecided bool
	}{
		{[]int{400, 401, 402}, true},
		{[]int{400, 301}, false},
		{[]int{300}, false},
		{[]int{150}, false},
		{[]int{9999}, true},
	} {
		err := undecidedUnlessProven(tc.pids, members, swept, "refused")
		if !errors.Is(err, ErrNotAttestable) || err.Error() != "refused" {
			t.Fatalf("%v: not the refusal it was given: %v", tc.pids, err)
		}
		if errors.Is(err, ErrUndecidedStrangers) != tc.wantUndecided {
			t.Fatalf("%v: undecided-strangers cause = %v, want %v", tc.pids, !tc.wantUndecided, tc.wantUndecided)
		}
	}
}
