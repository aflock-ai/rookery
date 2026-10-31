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
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const seccompProbeChildEnv = "FANOTIFY_PGID_PROBE_SECCOMP_CHILD"

// Codex, #15886: the gate took EPERM from pidfd_send_signal(leader, 0) to mean
// the leader was alive. A seccomp filter (or an LSM) can return EPERM without
// looking at the task, so under one a reaped leader still vouched for its pgid
// number, and a foreign group that reused it passed. The child process here
// installs a real filter that denies pidfd_send_signal, after the leader has
// been reaped; the gate must not call the group the build's. It runs in a
// re-exec'd child because a seccomp filter cannot be removed.
func TestPgidGateLeaderProbeDeniedBySeccompAfterExitIsNotOurs(t *testing.T) {
	if os.Getenv(seccompProbeChildEnv) == "1" {
		seccompProbeChild(t)
		return
	}
	var out bytes.Buffer
	c := exec.Command(os.Args[0], "-test.run=^TestPgidGateLeaderProbeDeniedBySeccompAfterExitIsNotOurs$", "-test.v", "-test.count=1") //nolint:gosec // this test binary
	c.Env = append(os.Environ(), seccompProbeChildEnv+"=1")
	c.Stdout, c.Stderr = &out, &out
	err := runArmed(c)
	if s := out.String(); strings.Contains(s, "--- SKIP") {
		t.Skipf("child skipped:\n%s", s)
	}
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out.String())
	}
}

func seccompProbeChild(t *testing.T) {
	h := newCloseWriteHandler(t, t.TempDir())
	leader := exec.Command("/bin/sleep", "600")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(leader); err != nil {
		t.Fatal(err)
	}
	pid := leader.Process.Pid
	h.SetBuildPgid(pid)
	if h.buildLeader.Load() == nil {
		_ = leader.Process.Kill()
		_ = leader.Wait()
		t.Skip(skipWithoutPidfdMsg)
	}
	// Reaped before the filter goes in: os.Process signals through a pidfd.
	_ = leader.Process.Kill()
	_ = leader.Wait()
	if _, err := unix.Getpgid(pid); !errors.Is(err, unix.ESRCH) {
		t.Skipf("pid %d still resolves after reap (%v)", pid, err)
	}
	if err := denyPidfdSendSignal(); err != nil {
		t.Skipf("cannot install a seccomp filter here: %v", err)
	}
	self, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(self) }()
	if err := unix.PidfdSendSignal(self, 0, nil, 0); !errors.Is(err, unix.EPERM) {
		t.Skipf("the filter did not deny pidfd_send_signal (got %v)", err)
	}
	if got := h.buildGroupState(pid); got == groupOurs {
		t.Fatalf("leader %d was reaped and a seccomp filter denies the signal probe, yet the gate says its pgid is still the build's", pid)
	}
}

// denyPidfdSendSignal installs, on every thread, a seccomp filter that fails
// pidfd_send_signal (424 on every architecture) with EPERM.
func denyPidfdSendSignal() error {
	const (
		sysPidfdSendSignal  = 424
		seccompSetModeFilt  = 1 // SECCOMP_SET_MODE_FILTER
		seccompFilterTsync  = 1 // SECCOMP_FILTER_FLAG_TSYNC
		seccompRetAllow     = 0x7fff0000
		seccompRetErrnoPerm = 0x00050000 | uint32(unix.EPERM)
	)
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // seccomp_data.nr
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: sysPidfdSendSignal},
		{Code: unix.BPF_RET | unix.BPF_K, K: seccompRetErrnoPerm},
		{Code: unix.BPF_RET | unix.BPF_K, K: seccompRetAllow},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, seccompSetModeFilt, seccompFilterTsync, uintptr(unsafe.Pointer(&prog))); e != 0 { //nolint:gosec // G103: the seccomp(2) ABI takes a pointer
		return e
	}
	return nil
}

// The liveness probe can fail (a poll error, a closed descriptor). An error is
// never proof the leader is alive: with nothing else naming the build the
// group is unbound, and under the ptrace tracer cilock's tracee still is.
func TestPgidGateLeaderProbeErrorIsNeverOurs(t *testing.T) {
	skipWithoutPidfd(t)
	probeErr := func(int) (bool, error) { return false, unix.EIO }

	t.Run("untraced", func(t *testing.T) {
		h := newCloseWriteHandler(t, t.TempDir())
		leader := exec.Command("/bin/sleep", "600")
		leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := startArmed(leader); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = leader.Process.Kill(); _ = leader.Wait() })
		h.SetBuildPgid(leader.Process.Pid)
		h.pollPidfd = probeErr
		h.buildTracer.Store(0)
		if got := h.buildGroupState(leader.Process.Pid); got != groupUnbound {
			t.Fatalf("the leader probe failed and nothing else names the build, yet the verdict is %d, want unbound (%d)", got, groupUnbound)
		}
	})
	t.Run("traced-by-cilock", func(t *testing.T) {
		h := newCloseWriteHandler(t, t.TempDir())
		leader, tracer := startTracedLeader(t)
		h.SetBuildPgid(leader)
		if got := h.buildTracer.Load(); got != int64(tracer) {
			t.Fatalf("buildTracer = %d, want the tracer thread %d even with a pidfd", got, tracer)
		}
		h.pollPidfd = probeErr
		if got := h.buildGroupState(leader); got != groupOurs {
			t.Fatalf("the leader probe failed but cilock traces the opener; verdict %d, want ours", got)
		}
	})
}
