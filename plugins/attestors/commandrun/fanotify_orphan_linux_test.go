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
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// A child started while the fanotify gate is armed dies with cilock; one
// started without it does not (#15658).
func TestGatedStartSetsTheParentDeathSignal(t *testing.T) {
	for _, armed := range []bool{true, false} {
		c := exec.Command("true")
		if err := startWithoutCollector(c, armed); err != nil {
			t.Skipf("no true: %v", err)
		}
		_ = c.Wait()
		var got syscall.Signal
		if c.SysProcAttr != nil {
			got = c.SysProcAttr.Pdeathsig
		}
		want := syscall.Signal(0)
		if armed {
			want = syscall.SIGKILL
		}
		if got != want {
			t.Errorf("armed=%v: Pdeathsig = %v, want %v", armed, got, want)
		}
	}
}

// orphanChildEnv makes this test binary the "cilock" of the orphan test: it
// arms a fanotify group in a mount namespace of its own, starts nobody to
// read it, and starts a build whose exec waits on that group for good.
const orphanChildEnv = "COMMANDRUN_FANOTIFY_ORPHAN_CILOCK"

// procForkNoExec is PF_FORKNOEXEC (include/linux/sched.h): forked, not yet
// exec'd.
const procForkNoExec = 0x40

// cilock dying while the build it forked is between fork and exec must not
// leave the build waiting on cilock's fanotify group forever (#15658, the
// two orphans on tracebench-1). The "cilock" here arms a group and never
// reads it, so the build's exec waits on a permission answer that never
// comes; the test kills cilock in that window, and the build must be gone
// within seconds. Without the parent death signal it waits until this test
// kills it (the wait is killable), so a red run strands nothing.
func TestAGatedBuildDiesWithCilockBeforeItExecs(t *testing.T) {
	if dir := os.Getenv(orphanChildEnv); dir != "" {
		runOrphanCilock(t, dir)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("a fanotify permission group needs root")
	}
	if err := fanotifyProbe(t.TempDir()); err != nil {
		t.Skipf("fanotify permission events are unavailable here: %v", err)
	}
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cilock := exec.Command(self, "-test.run=^TestAGatedBuildDiesWithCilockBeforeItExecs$", "-test.count=1") //nolint:gosec // re-exec of this test binary
	cilock.Env = append(os.Environ(), orphanChildEnv+"="+dir)
	var out strings.Builder
	cilock.Stdout, cilock.Stderr = &out, &out
	if err := cilock.Start(); err != nil {
		t.Fatal(err)
	}
	cilockDone := make(chan struct{})
	go func() { _ = cilock.Wait(); close(cilockDone) }()

	// The build, forked and not yet exec'd: its exec is waiting on the group.
	build := 0
	for deadline := time.Now().Add(30 * time.Second); build == 0 && time.Now().Before(deadline); {
		select {
		case <-cilockDone:
			t.Fatalf("cilock exited before its build was forked:\n%s", out.String())
		case <-time.After(20 * time.Millisecond):
		}
		build = forkedChildNotExeced(cilock.Process.Pid)
	}
	if build == 0 {
		_ = cilock.Process.Kill()
		t.Fatalf("no forked, unexec'd child of cilock appeared in 30s:\n%s", out.String())
	}
	// Let the exec reach its permission wait.
	time.Sleep(200 * time.Millisecond)

	if err := cilock.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-cilockDone
	gone := false
	for deadline := time.Now().Add(10 * time.Second); !gone && time.Now().Before(deadline); {
		gone = !alive(build)
		if !gone {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !gone {
		state := readProcStatus(build)
		_ = unix.Kill(build, unix.SIGKILL) // the wait is killable: nothing is left behind
		t.Fatalf("cilock died while its build %d was between fork and exec, and the build was still waiting 10s later on the group it pinned (#15658):\n%s", build, state)
	}
}

// runOrphanCilock arms a group with nobody reading it and starts a build
// whose binary sits under its marks, the way runCmd does.
func runOrphanCilock(t *testing.T, dir string) {
	// Everything this process opens on the marked mounts once the group is
	// armed waits for good (nobody reads it), so the build's binary is in
	// place first.
	bin := copyExecutable(t, "true", dir)
	mounts, leave, err := enterBuildMountNS()
	if err != nil {
		t.Fatalf("mount namespace: %v", err)
	}
	defer func() { _ = leave() }()
	h, err := fanotifyNew(dir, mounts...)
	if err != nil {
		t.Fatalf("fanotify: %v", err)
	}
	defer func() { _ = h.Close() }()
	c := exec.Command(bin) //nolint:gosec // test binary
	c.Dir = dir
	// Files already open, so Start opens nothing (a nil one is /dev/null).
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Blocks for good: the exec waits on a group nobody reads, until the
	// test kills this process.
	_ = startWithoutCollector(c, true)
	t.Fatal("the build's exec was answered, with nobody reading the group")
}

// forkedChildNotExeced is a child of ppid that has forked and not exec'd, or 0.
func forkedChildNotExeced(ppid int) int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) //nolint:gosec // G304: a /proc stat file
		if err != nil {
			continue
		}
		// After the ")" closing the comm: state ppid pgrp session tty tpgid flags.
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) < 7 {
			continue
		}
		parent, _ := strconv.Atoi(f[1])
		flags, _ := strconv.ParseUint(f[6], 10, 64)
		if parent == ppid && flags&procForkNoExec != 0 {
			return pid
		}
	}
	return 0
}

func readProcStatus(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)) //nolint:gosec // G304: a /proc status file
	return string(b)
}

// The death signal follows the forking thread, not the process
// (golang/go#27505). A gated build that outlives everything runCmd does
// between the fork and the reap must not be killed by it: in each trace
// mode, a gated build that runs for seconds and forks a child of its own
// exits 0.
func TestAGatedBuildIsNotKilledByItsOwnRun(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a fanotify permission group needs root")
	}
	if err := fanotifyProbe(t.TempDir()); err != nil {
		t.Skipf("fanotify permission events are unavailable here: %v", err)
	}
	for _, mode := range []string{"ptrace", "ebpf"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "ptrace" {
				forceEBPFUnavailable(t)
			} else if reason := ebpfKernelSkipReason(ebpf.KernelLacks()); reason != "" {
				t.Skip(reason)
			}
			t.Setenv(EnvVarTraceMode, mode)
			t.Setenv(EnvVarFanotify, "1")
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			actx, err := attestation.NewContext("gated-lifetime", []attestation.Attestor{},
				attestation.WithContext(ctx), attestation.WithWorkingDir(dir), attestation.WithHashes(defaultHashes()))
			if err != nil {
				t.Fatal(err)
			}
			rc := New(WithCommand([]string{"/bin/sh", "-c", "sleep 2 & wait; sleep 1; echo done > " + filepath.Join(dir, "out")}),
				WithTracing(true), WithSilent(true))
			err = rc.Attest(actx)
			if err != nil {
				t.Fatalf("a gated build was cut short: %v", err)
			}
			if rc.fanotifyOutcome.State != fanotifyActive {
				t.Fatalf("the fanotify gate was not active (%s); the test proves nothing", rc.fanotifyOutcome.Reason)
			}
			if rc.ExitCode != 0 {
				t.Fatalf("exit code %d, want 0 (a SIGKILL from a dead forking thread?)", rc.ExitCode)
			}
			if b, err := os.ReadFile(filepath.Join(dir, "out")); err != nil || string(b) != "done\n" { //nolint:gosec // test file
				t.Fatalf("the build did not finish its work: %q %v", b, err)
			}
		})
	}
}
