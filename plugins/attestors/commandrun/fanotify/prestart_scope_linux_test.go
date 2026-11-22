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

package fanotify

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Between arming the marks and learning the build's process group
// (SetBuildPgid, right after c.Start), the handler cannot ask whether a
// sender is in the build's group. It used to take every event as the
// build's there (#15892). Armed the way New arms it (scopeBeforeStart), it
// takes an event as the build's only when the sender's group leader is a
// child of cilock: the build is started with Setpgid from cilock, so in that
// window its group leader is cilock's child and nothing outside cilock's
// tree is.

func preStartHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	root := t.TempDir()
	h := newCloseWriteHandler(t, filepath.Join(root, "ws"))
	h.fd = -1 // closed: the harvest may re-read
	h.scopeBeforeStart = true
	if err := os.MkdirAll(filepath.Join(root, "ws"), 0o755); err != nil {
		t.Fatal(err)
	}
	return h, filepath.Join(root, "ws")
}

func isProduct(h *Handler, path string) bool {
	confirmed, unresolved := h.FinalCloseWriteDigests()
	_, ok := confirmed[path]
	return ok || unresolved[path]
}

// startCilockChild starts a group leader whose parent is this process (the
// stand-in for cilock), as the build is started.
func startCilockChild(t *testing.T) int {
	t.Helper()
	c := exec.Command("/bin/sleep", "600")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return c.Process.Pid
}

func TestPreStartCloseByAProcessOutsideCilocksTreeIsForeign(t *testing.T) {
	h, ws := preStartHandler(t)
	out := filepath.Join(ws, "out.o")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, 1) // init: alive, never cilock's child
	if isProduct(h, out) {
		t.Fatal("a close-write by a process outside cilock's tree, read before the build's group was known, became a product")
	}
	if s := h.GetStats(); s.ForeignSkips != 1 || s.PreStartEvents != 1 || s.PreStartBuild != 0 {
		t.Fatalf("foreign %d, pre-start %d, pre-start build %d; want 1, 1, 0", s.ForeignSkips, s.PreStartEvents, s.PreStartBuild)
	}
}

func TestPreStartCloseByCilocksChildGroupIsTheBuilds(t *testing.T) {
	h, ws := preStartHandler(t)
	out := filepath.Join(ws, "out.o")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, startCilockChild(t))
	if !isProduct(h, out) {
		t.Fatal("the build's own close-write, read before SetBuildPgid, was not taken as the build's")
	}
	if s := h.GetStats(); s.ForeignSkips != 0 || s.PreStartBuild != 1 || s.PreStartUndecided != 0 {
		t.Fatalf("foreign %d, pre-start build %d, undecided %d; want 0, 1, 0", s.ForeignSkips, s.PreStartBuild, s.PreStartUndecided)
	}
}

// The group leader's parent could not be read: not shown to be the build's,
// so foreign, and counted for the coverage gap.
func TestPreStartCloseWhoseLeaderCannotBeReadIsForeignAndCounted(t *testing.T) {
	h, ws := preStartHandler(t)
	h.readPPID = func(int) (int, error) { return 0, errors.New("stat unreadable") }
	out := filepath.Join(ws, "out.o")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, startCilockChild(t))
	if isProduct(h, out) {
		t.Fatal("a close-write whose group leader could not be read became a product")
	}
	if s := h.GetStats(); s.PreStartUndecided != 1 || s.ForeignSkips != 1 {
		t.Fatalf("undecided %d, foreign %d; want 1, 1", s.PreStartUndecided, s.ForeignSkips)
	}
}

// After SetBuildPgid the group decides, as before.
func TestPreStartScopeEndsWhenTheBuildsGroupIsKnown(t *testing.T) {
	h, ws := preStartHandler(t)
	h.SetBuildPgid(1) // a group the child is not in
	out := filepath.Join(ws, "out.o")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, startCilockChild(t))
	if isProduct(h, out) {
		t.Fatal("a close-write outside the build's known group became a product")
	}
	if s := h.GetStats(); s.PreStartEvents != 0 {
		t.Fatalf("pre-start events %d after SetBuildPgid", s.PreStartEvents)
	}
}

// A close-write the kernel delivered with no fd: its file is unknown, so it
// is counted for the coverage gap, not only for the harvest (#15892 (a)).
func TestCloseWriteWithNoFdIsCounted(t *testing.T) {
	h, _ := preStartHandler(t)
	h.handleOne(&unix.FanotifyEventMetadata{Mask: unix.FAN_CLOSE_WRITE, Fd: -1, Pid: 4321})
	if s := h.GetStats(); s.CloseWritesNoFd != 1 {
		t.Fatalf("CloseWritesNoFd = %d, want 1", s.CloseWritesNoFd)
	}
}

// A cilock child started without Setpgid (any helper cilock runs) is in
// cilock's own process group, whose leader is not cilock's child: foreign.
func TestPreStartCloseByACilockChildOutsideTheBuildsGroupIsForeign(t *testing.T) {
	h, ws := preStartHandler(t)
	c := exec.Command("/bin/sleep", "600")
	if err := startArmed(c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	out := filepath.Join(ws, "out.o")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, c.Process.Pid)
	if isProduct(h, out) {
		t.Fatal("a close-write by a cilock child outside the build's group became a product")
	}
	if s := h.GetStats(); s.PreStartBuild != 0 || s.ForeignSkips != 1 {
		t.Fatalf("pre-start build %d, foreign %d; want 0, 1", s.PreStartBuild, s.ForeignSkips)
	}
}

// Every reading the gate can make of a sender in the pre-start window. The
// numbers are a sender S, its group number L, cilock C, and another pid X.
// Only "L's parent is cilock and L leads its own group" is the build's. In
// particular the number L reused by a cilock child that does not lead its
// own group (the race between reading S's group and reading L) is foreign,
// and every read error is foreign and counted undecided.
func TestPreStartGateOverEveryReading(t *testing.T) {
	const S, L, X = 4001, 4000, 4999
	errRead := errors.New("unreadable")
	type reading struct {
		pgidS   int
		pgidSE  error
		ppidL   int // 0 means "cilock"
		ppidLE  error
		pgidL   int
		pgidLE  error
		build   bool
		undecid bool
		held    bool // senderErr set: the close is held for AttributeExitedClosers
	}
	self := 0 // replaced by the handler's selfPID
	for name, r := range map[string]reading{
		"the build's group leader":            {pgidS: L, ppidL: self, pgidL: L, build: true},
		"sender exited":                       {pgidSE: unix.ESRCH, held: true},
		"sender unreadable":                   {pgidSE: errRead, undecid: true, held: true},
		"leader's parent unreadable":          {pgidS: L, ppidLE: errRead, undecid: true},
		"leader not cilock's child":           {pgidS: L, ppidL: X, pgidL: L},
		"L reused by a non-leader cilock kid": {pgidS: L, ppidL: self, pgidL: X},
		"leader's group unreadable":           {pgidS: L, ppidL: self, pgidLE: errRead, undecid: true},
		"leader exited between reads":         {pgidS: L, ppidL: self, pgidLE: unix.ESRCH, undecid: true, held: true},
		// The sender is its own leader, read between its exit and its reap
		// (getpgid answers for a zombie) and reaped before its parent is
		// read: /proc/<L>/stat is gone. As with a sender that exited, its
		// close may be the build's, so it is held, never dropped (#16657:
		// TestHandler_CancelKeepsQueuedEvents lost out200 about 1 in 13 runs).
		"leader reaped before its parent read": {pgidS: L, ppidLE: os.ErrNotExist, undecid: true, held: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := preStartHandler(t)
			h.getpgid = func(pid int) (int, error) {
				switch pid {
				case S:
					return r.pgidS, r.pgidSE
				case L:
					return r.pgidL, r.pgidLE
				}
				return 0, unix.ESRCH
			}
			h.readPPID = func(pid int) (int, error) {
				if pid != L {
					return 0, unix.ESRCH
				}
				if r.ppidL == self {
					return h.selfPID, r.ppidLE
				}
				return r.ppidL, r.ppidLE
			}
			notBuild, senderErr := h.preStartNotBuild(S)
			if notBuild == r.build {
				t.Fatalf("build = %v, want %v", !notBuild, r.build)
			}
			if (senderErr != nil) != r.held {
				t.Fatalf("senderErr = %v: held = %v, want %v", senderErr, senderErr != nil, r.held)
			}
			if got := h.GetStats().PreStartUndecided == 1; got != r.undecid {
				t.Fatalf("undecided = %v, want %v", got, r.undecid)
			}
		})
	}
}

// asBuild starts cmd the way runCmd starts the build: cilock's child and the
// leader of its own process group. Handler tests that never call
// SetBuildPgid rely on it, since before SetBuildPgid only such a group is
// the build's (preStartNotBuild).
func asBuild(cmd *exec.Cmd) *exec.Cmd {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	return cmd
}

// The whole path for #16657: a close-write whose sender, its own group
// leader, was reaped between the handler's getpgid and its read of the
// leader's parent is held for AttributeExitedClosers, so the record can
// decide it; it was dropped, neither hashed nor held.
func TestPreStartCloseWhoseLeaderWasReapedIsHeld(t *testing.T) {
	h, ws := preStartHandler(t)
	pid := startCilockChild(t)
	h.readPPID = func(int) (int, error) { return 0, os.ErrNotExist }
	out := filepath.Join(ws, "out200")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, pid)
	build, _ := h.AttributeExitedClosers(func(c ExitedClose) bool { return c.Pid == pid })
	if len(build) != 1 || build[0].Path != out {
		t.Fatalf("held build closes %v; the close-write was dropped, neither hashed nor held", build)
	}
	if _, unresolved := h.FinalCloseWriteDigests(); !unresolved[out] {
		t.Fatal("the held close of the build's file is no unresolved product")
	}
}

// A /proc/<pid>/stat read that races the reap of <pid> succeeds with ppid 0
// and pgid -1: do_task_stat fills them only under lock_task_sighand, and
// release_task has cleared sighand by then (Linux 6.1 fs/proc/array.c). The
// shell's close-write read in that window was taken for a foreign sender's
// (ppid != cilock) and dropped, neither hashed nor held (#22047: out17 of 20
// on debian12-amd64). A reaped task's parent is no answer; it is gone.
func TestParsePPIDOfATaskReapedMidRead(t *testing.T) {
	reaped := []byte("4242 (sh) Z 0 -1 -1 0 -1 4210688 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n")
	if _, err := parsePPID(4242, reaped); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("parent 0 read as %v, want a gone task (os.ErrNotExist)", err)
	}
	init1 := []byte("1 (init) S 0 1 1 0 -1 4210688\n")
	if got, err := parsePPID(1, init1); err != nil || got != 0 {
		t.Fatalf("a live pid 1 read as %d, %v; want its parent 0 kept", got, err)
	}
	live := []byte("4242 (s) h) S 77 4242 4242 0 -1 4210688\n")
	if got, err := parsePPID(4242, live); err != nil || got != 77 {
		t.Fatalf("live stat read as %d, %v; want parent 77", got, err)
	}
}

func TestPreStartCloseWhoseStatReadRacedTheReapIsHeld(t *testing.T) {
	h, ws := preStartHandler(t)
	pid := startCilockChild(t)
	h.getpgid = func(int) (int, error) { return pid, nil }
	h.readPPID = func(p int) (int, error) {
		return parsePPID(p, []byte("1 (sh) Z 0 -1 -1 0 -1 4210688\n"))
	}
	out := filepath.Join(ws, "out17")
	writeFile(t, out, finalDigestV1)
	deliverCloseWrite(t, h, out, pid)
	build, _ := h.AttributeExitedClosers(func(c ExitedClose) bool { return c.Pid == pid })
	if len(build) != 1 || build[0].Path != out {
		t.Fatalf("held build closes %v; the close-write was dropped, neither hashed nor held", build)
	}
	if _, unresolved := h.FinalCloseWriteDigests(); !unresolved[out] {
		t.Fatal("the held close of the build's file is no unresolved product")
	}
}
