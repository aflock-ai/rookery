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

package sandbox

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// statLine is a /proc/<pid>/stat line through the flags field (the 7th field
// after the command name) and a few more, with the given state and flags.
func statLine(state string, flags uint64) []byte {
	return []byte("4242 (sandbox.test) " + state + " 1 4242 4242 0 -1 " + strconv.FormatUint(flags, 10) + " 0 0 0 0 1 2 3 4 20 0 9 0 100 200000 3000")
}

func statusText(sigPnd, shdPnd string) []byte {
	return []byte("Name:\tsandbox.test\nState:\tR (running)\nTgid:\t4242\nSigQ:\t0/63432\nSigPnd:\t" + sigPnd + "\nShdPnd:\t" + shdPnd + "\nSigBlk:\t0000000000000000\n")
}

// #25266: a grandchild "still alive after Run returned" is a containment gap
// only if nothing killed it. One the sandbox did SIGKILL but a loaded host has
// not yet let finish exiting is a slow death. procDying tells them apart from
// the kernel's own record: SIGKILL pending on the thread or the process, or
// PF_EXITING set once the exit has begun.
func TestProcDyingReadsTheKernelsKillRecord(t *testing.T) {
	const none = "0000000000000000"
	const kill = "0000000000000100" // bit 8 is signal 9
	const kernelPFExiting = 0x4     // include/linux/sched.h, spelled out here rather than read from the code under test
	const pfForkNoExec = 0x40       // an unrelated flag that must not count
	for _, c := range []struct {
		name         string
		stat, status []byte
		want         bool
	}{
		{"running, nothing pending", statLine("R", 0x400100), statusText(none, none), false},
		{"sleeping, unrelated flag", statLine("S", pfForkNoExec), statusText(none, none), false},
		{"SIGTERM pending only", statLine("S", 0), statusText("0000000000004000", none), false},
		{"SIGKILL pending on the thread", statLine("D", 0), statusText(kill, none), true},
		{"SIGKILL pending on the process", statLine("D", 0), statusText(none, kill), true},
		{"SIGKILL among others", statLine("R", 0), statusText("0000000000004102", none), true},
		{"exit under way", statLine("R", kernelPFExiting|0x400000), statusText(none, none), true},
		{"command name with spaces and parens", []byte("4242 (a) b (c) R 1 4242 4242 0 -1 4 0"), statusText(none, none), true},
		{"truncated stat", []byte("4242 (x) R 1"), statusText(none, none), false},
		{"malformed pending mask", statLine("R", 0), statusText("zz", none), false},
		{"empty status", statLine("R", 0), nil, false},
	} {
		if got := procDying(c.stat, c.status); got != c.want {
			t.Errorf("%s: procDying = %v, want %v", c.name, got, c.want)
		}
	}
}

// The live read agrees: a process nobody signaled, running or stopped, is not
// dying, so assertDead fails it as an escape instead of waiting on it.
func TestKilledOrExitingIsFalseForAnUnsignaledProcess(t *testing.T) {
	c := exec.Command("/bin/sleep", "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	pid := c.Process.Pid
	if dying, ok := killedOrExiting(pid); !ok || dying {
		t.Fatalf("an unsignaled sleep: killedOrExiting = (%v, %v), want (false, true)", dying, ok)
	}
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	stopped := false
	for i := 0; i < 500 && !stopped; i++ {
		if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
			if j := bytes.LastIndexByte(b, ')'); j >= 0 && len(b) > j+2 && b[j+2] == 'T' {
				stopped = true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !stopped {
		t.Fatal("the kernel never reported the sleep stopped")
	}
	if dying, ok := killedOrExiting(pid); !ok || dying {
		t.Fatalf("a stopped process: killedOrExiting = (%v, %v), want (false, true)", dying, ok)
	}
	_ = syscall.Kill(pid, syscall.SIGCONT)
	if _, ok := killedOrExiting(1 << 30); ok {
		t.Fatal("a pid with no /proc entry must report ok=false")
	}
}
