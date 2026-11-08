// jade:ring merge-queue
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

// End-to-end, under real eBPF (CAP_BPF + CAP_PERFMON + CAP_SYS_CHROOT; skipped otherwise).

package commandrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const execChrootHelperEnv = "COMMANDRUN_EXEC_CHROOT_HELPER"

// A build that chroots and execs a program inside the chroot names the program
// by its path inside the chroot. The exec event's name and the kernel's d_path
// of the image are both relative to the task's root, so the hash job, which
// opened that name in cilock's root, found nothing there: every exec inside a
// build-made chroot (mock, pbuilder, debootstrap, a sandbox) carried no program
// digest and counted execs-undigested. Found by the trfuzz differential fuzzer
// (one-op repro: chroot, then exec a copy of a static binary inside it).
func TestEBPF_E2E_ChrootExecIsDigested(t *testing.T) {
	if testing.Short() || os.Getenv(execChrootHelperEnv) != "" {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	if os.Geteuid() != 0 {
		t.Skip("chroot needs CAP_SYS_CHROOT")
	}
	// The build calls chroot, which needs CAP_SYS_CHROOT: a traced build under
	// a root tracer has it only when the operator keeps it (#17639). Without
	// this the helper's chroot fails with EPERM and nothing execs inside it.
	t.Setenv(traceeUserEnv, traceeUserInherit)
	root := t.TempDir()
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(root, "t")
	if err := os.WriteFile(inner, self, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(execChrootHelperEnv, "chroot:"+root)
	rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestExecChrootHelper$", "-test.count=1"})
	want := sha256Hex(t, self)
	for i := range rc.Processes {
		p := &rc.Processes[i]
		if p.Program != "/t" {
			continue
		}
		if p.ProgramDigest == nil {
			t.Fatalf("exec inside a chroot recorded with no digest (execsUndigested %d)", rc.Summary.Diagnostics.ExecsUndigested)
		}
		if got := firstHex(p.ProgramDigest); got != want {
			t.Fatalf("chroot exec ProgramDigest = %s, want the binary's %s", got, want)
		}
		return
	}
	t.Fatal("the exec inside the chroot is in no process record")
}

// TestExecChrootHelper is the traced command: it chroots into the directory
// the test prepared and execs the copy of this test binary inside it, which
// runs TestExecChrootSleeper and stays alive long enough for its exec event to
// be recorded while the process (and so /proc/<pid>/root) still exists.
func TestExecChrootHelper(t *testing.T) {
	v := os.Getenv(execChrootHelperEnv)
	switch {
	case v == "":
		return // run only by TestEBPF_E2E_ChrootExecIsDigested; a skip would turn the kernel matrix red
	case v == "sleeper":
		return
	}
	root := v[len("chroot:"):]
	if err := syscall.Chroot(root); err != nil {
		t.Fatalf("chroot %s: %v", root, err)
	}
	if err := os.Chdir("/"); err != nil {
		t.Fatal(err)
	}
	env := []string{execChrootHelperEnv + "=sleeper"}
	err := syscall.Exec("/t", []string{"/t", "-test.run=^TestExecChrootSleeper$", "-test.count=1"}, env)
	t.Fatalf("exec /t in chroot: %v", err)
}

// TestExecChrootSleeper is what runs inside the chroot.
func TestExecChrootSleeper(t *testing.T) {
	if os.Getenv(execChrootHelperEnv) != "sleeper" {
		return
	}
	time.Sleep(370 * time.Millisecond)
}
