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
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// inRootLeaderEnv makes this test binary, as a child, run inRootLocked from
// init, on the main goroutine locked to the thread-group leader, and print
// what it found: "ran-on-leader=<bool> cwd-moved=<bool> root-moved=<bool>".
const inRootLeaderEnv = "COMMANDRUN_TEST_INROOT_ON_LEADER"

func init() {
	if os.Getenv(inRootLeaderEnv) == "" {
		return
	}
	runtime.LockOSThread() // init runs on the leader; stay there
	if unix.Gettid() != unix.Getpid() {
		fmt.Println("setup: init is not on the leader")
		os.Exit(0)
	}
	jail, err := os.MkdirTemp("", "inroot")
	if err != nil {
		fmt.Println("setup:", err)
		os.Exit(0)
	}
	root, err := unix.Open(jail, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		fmt.Println("setup:", err)
		os.Exit(0)
	}
	cwd, _ := os.Readlink("/proc/self/cwd")
	top, _ := os.Readlink("/proc/self/root")
	onLeader := false
	inRootLocked(root, func() (string, bool) {
		onLeader = unix.Gettid() == unix.Getpid()
		return "", false
	}, false)
	cwdAfter, _ := os.Readlink("/proc/self/cwd")
	topAfter, _ := os.Readlink("/proc/self/root")
	_ = os.Remove(jail)
	fmt.Printf("ran-on-leader=%v cwd-moved=%v root-moved=%v\n", onLeader, cwdAfter != cwd, topAfter != top)
	os.Exit(0)
}

// The merge-group failure of TestPtraceNameResolvedThroughALinkAtEntryIsCounted
// after #14120: inRoot's goroutine landed on the thread-group leader, and the
// unshare, fchdir and chroot moved cilock's own root and cwd for the rest of
// the process. Here the work is offered the leader on purpose: it must run on
// another thread and leave the leader's root and cwd where they were.
func TestInRootOnTheLeaderMovesNothingOfCilocks(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), inRootLeaderEnv+"=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "ran-on-leader=false cwd-moved=false root-moved=false" {
		t.Fatalf("inRootLocked offered the leader: %s", got)
	}
}

// The same from ordinary goroutines, wherever the scheduler puts them.
func TestInRootNeverMovesTheLeadersRootOrCwd(t *testing.T) {
	leaderCwd := fmt.Sprintf("/proc/%d/cwd", os.Getpid())
	want, err := os.Readlink(leaderCwd)
	if err != nil {
		t.Fatal(err)
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(root) }()
	var onLeader atomic.Int32
	var wg sync.WaitGroup
	for range 2000 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			inRoot(root, func() (string, bool) {
				if unix.Gettid() == unix.Getpid() {
					onLeader.Add(1)
				}
				return "", false
			})
		}()
	}
	wg.Wait()
	if got, _ := os.Readlink(leaderCwd); onLeader.Load() != 0 || got != want {
		t.Fatalf("inRoot ran on the leader %d times; the leader's cwd is %q, was %q", onLeader.Load(), got, want)
	}
}
