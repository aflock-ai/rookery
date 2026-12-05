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

// jade:ring local

package commandrun

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// On mint-4 (#25153) the nested child of TestDarwinNestedSandboxFailsLoudly
// never reported. The parent waited on it with no deadline until go test's
// 30m watchdog ended the binary, and the child, with a forked process of its
// own, survived as an orphan. Every later commandrun run on that Mac then
// waited out the host churn lock and failed.

// nestedChildHangEnv makes the nested child hang instead of tracing, the way
// it hung on mint-4: the child and a process it started stay alive and never
// report. Only TestDarwinNestedSandboxHangFailsWithinDeadline sets it.
const nestedChildHangEnv = "CILOCK_TEST_NESTED_CHILD_HANG"

// nestedChildDeadline bounds the whole nested child run. An honest child
// refuses within one canary window (canaryTimeout, 15s) per trace attempt and
// traceScript makes at most undecidedAttempts of them, so three minutes is far
// past any honest run and well inside go test's 30m watchdog.
var nestedChildDeadline = 3 * time.Minute

// hangLikeAStuckNestedSandbox starts a grandchild in this process's group,
// names it, and waits on it. The grandchild is bounded (five minutes) so a
// harness that fails to kill the group still leaves nothing behind for good.
func hangLikeAStuckNestedSandbox(t *testing.T) {
	g := exec.Command("/bin/sleep", "300")
	if err := g.Start(); err != nil {
		t.Fatalf("start the hanging grandchild: %v", err)
	}
	fmt.Printf("NESTED-GRANDCHILD: %d\n", g.Process.Pid)
	_ = os.Stdout.Sync()
	_ = g.Wait()
}

// nestedChildQuitGrace is how long a child that overran its deadline gets,
// after SIGQUIT, to print its goroutine dump before its group is killed.
const nestedChildQuitGrace = 10 * time.Second

// runNestedSandboxChild runs this test binary inside sandbox-exec as the
// nested child and returns everything it printed, within deadline.
//
// The child leads its own process group (sandbox-exec execs the binary, so
// the group is the child's), and whatever the child started is killed with
// it on every return, not only on the deadline: a straggler would otherwise
// outlive the test. At the deadline the child first gets SIGQUIT, so the Go
// runtime prints where it is stuck into the output this returns.
func runNestedSandboxChild(t *testing.T, deadline time.Duration, extraEnv ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	// #nosec G204 -- the test binary's own path and fixed arguments.
	child := exec.CommandContext(ctx, sandboxExecPath, "-p", sandboxProfile, "--",
		os.Args[0], "-test.run", "TestDarwinNestedSandboxFailsLoudly", "-test.v")
	child.Env = append(append(os.Environ(), "CILOCK_TEST_NESTED_CHILD=1"), extraEnv...)
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	child.Cancel = func() error { return child.Process.Signal(unix.SIGQUIT) }
	// After the deadline's SIGQUIT, Wait gives the child this long before it
	// kills it; the group sweep below then takes the rest of the group.
	child.WaitDelay = nestedChildQuitGrace
	var out bytes.Buffer
	child.Stdout, child.Stderr = &out, &out
	if err := child.Start(); err != nil {
		return nil, err
	}
	pgid := child.Process.Pid
	err := child.Wait()
	_ = unix.Kill(-pgid, unix.SIGKILL)
	if err != nil && ctx.Err() != nil {
		return out.Bytes(), fmt.Errorf("the nested child ran past its %s deadline and was killed with its process group "+
			"(a nested sandbox that neither starts nor refuses): %w", deadline, err)
	}
	return out.Bytes(), err
}

// TestDarwinNestedSandboxHangFailsWithinDeadline: a nested child that never
// reports must fail the test inside its deadline and leave no process behind,
// instead of holding the ring until go test's watchdog and then surviving it.
func TestDarwinNestedSandboxHangFailsWithinDeadline(t *testing.T) {
	const deadline = 5 * time.Second
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		out, err := runNestedSandboxChild(t, deadline, nestedChildHangEnv+"=1")
		done <- result{out, err}
	}()
	var r result
	select {
	case r = <-done:
	case <-time.After(deadline + time.Minute):
		t.Fatalf("the hanging nested child still held the test %s after its %s deadline",
			time.Since(start).Round(time.Second), deadline)
	}
	if r.err == nil {
		t.Fatalf("a nested child that never reported returned success:\n%s", r.out)
	}
	if !strings.Contains(r.err.Error(), "deadline") {
		t.Errorf("the failure does not say the nested child ran out its deadline: %v", r.err)
	}
	pid := namedPID(t, r.out, "NESTED-GRANDCHILD:")
	if !processGoneWithin(pid, 5*time.Second) {
		_ = unix.Kill(pid, unix.SIGKILL)
		t.Fatalf("the nested child's grandchild %d outlived the failed run", pid)
	}
}

// orphanRoleEnv drives TestDarwinTestBinaryDiesWithItsParent's copies of
// this binary: "middle" starts a leaf and then dies by SIGKILL, the way go
// test's watchdog or a killed ring ends a test binary; "leaf" waits five
// minutes, standing in for a test that hangs.
const orphanRoleEnv = "ROOKERY_COMMANDRUN_ORPHAN_ROLE"

// TestDarwinTestBinaryDiesWithItsParent: a commandrun test binary whose
// parent died must not keep running. An orphan keeps tracing and, as the
// host lock holder, keeps every later run on the Mac waiting (#25153).
func TestDarwinTestBinaryDiesWithItsParent(t *testing.T) {
	switch os.Getenv(orphanRoleEnv) {
	case "leaf":
		// init has run, so the parent watch started while the middle was
		// alive: the test exercises the watch noticing a parent die, not
		// only a parent already gone at start.
		fmt.Printf("LEAF-READY: %d\n", os.Getppid())
		_ = os.Stdout.Close()
		time.Sleep(5 * time.Minute)
		return
	case "middle":
		// #nosec G204 -- the test binary's own path and fixed arguments.
		leaf := exec.Command(os.Args[0], "-test.run=^TestDarwinTestBinaryDiesWithItsParent$")
		leaf.Env = append(os.Environ(), orphanRoleEnv+"=leaf")
		ready, err := leaf.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := leaf.Start(); err != nil {
			t.Fatalf("start the leaf: %v", err)
		}
		line, _ := bufio.NewReader(ready).ReadString('\n')
		if want := fmt.Sprintf("LEAF-READY: %d\n", os.Getpid()); line != want {
			_ = leaf.Process.Kill()
			t.Fatalf("the leaf reported %q, want %q", line, want)
		}
		fmt.Printf("LEAF-PID: %d\n", leaf.Process.Pid)
		_ = os.Stdout.Sync()
		_ = unix.Kill(os.Getpid(), unix.SIGKILL)
		select {}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// #nosec G204 -- the test binary's own path and fixed arguments.
	middle := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDarwinTestBinaryDiesWithItsParent$")
	middle.Env = append(os.Environ(), orphanRoleEnv+"=middle")
	out, _ := middle.Output()
	pid := namedPID(t, out, "LEAF-PID:")
	if !processGoneWithin(pid, 10*time.Second) {
		_ = unix.Kill(pid, unix.SIGKILL)
		t.Fatalf("the leaf %d kept running after its parent was killed", pid)
	}
}

// namedPID reads the pid a child printed after prefix.
func namedPID(t *testing.T, out []byte, prefix string) int {
	t.Helper()
	line := firstLineContaining(string(out), prefix)
	pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, prefix)))
	if err != nil || pid <= 1 {
		t.Fatalf("the child never named its %q process (%v):\n%s", prefix, err, out)
	}
	return pid
}

// processGoneWithin reports whether pid stops existing within wait.
func processGoneWithin(pid int, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}
