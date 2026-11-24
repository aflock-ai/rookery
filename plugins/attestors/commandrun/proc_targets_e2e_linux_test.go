// jade:ring merge-queue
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
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"testing"
)

func procDiagnosticsOf(t *testing.T, rc *CommandRun) *ProcDiagnostics {
	t.Helper()
	c := rc.captureDiagnostics()
	if c == nil || c.Proc == nil {
		t.Fatal("the trace carries no diagnostics.capture.proc")
	}
	return c.Proc
}

var procCommPath = regexp.MustCompile(`^/proc/[0-9]+/comm$`)

const procOpenE2EHelperEnv = "CILOCK_PROC_OPEN_E2E_HELPER"

// The traced command of TestEBPF_E2E_ProcOpenResolvesToTheTask: this test
// binary run again, reading its own comm file from Go. The traced command is
// the privilege-dropped tracee, which cannot make a pid namespace on a kernel
// that restricts unprivileged ones (Ubuntu 26.04); the child-namespace case,
// where the number in the path is not the host's, is the ebpf package's
// TestProcTargetNamesTheTaskTheKernelResolved, which runs as root.
func TestProcOpenE2EHelper(t *testing.T) {
	if os.Getenv(procOpenE2EHelperEnv) == "" {
		return // run only by TestEBPF_E2E_ProcOpenResolvesToTheTask; a skip would turn the kernel matrix red
	}
	if _, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getpid()) + "/comm"); err != nil {
		t.Fatal(err)
	}
}

// A /proc/<n>/comm open the build makes is answered in the trace with the task
// the kernel resolved, joined to the open by the procfs inode.
func TestEBPF_E2E_ProcOpenResolvesToTheTask(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(procOpenE2EHelperEnv, "1")
	rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestProcOpenE2EHelper$"})
	var reader *ProcessInfo
	var open *UnhashedOpen
	// The helper names its own comm file by its pid in the pid namespace it runs
	// in; the trace names the process by its host pid. So the process is found by
	// its program, and the open by the shape of the path.
	self := filepath.Base(os.Args[0])
	for i := range rc.Processes {
		if filepath.Base(rc.Processes[i].Program) != self {
			continue
		}
		for j := range rc.Processes[i].UnhashedOpens {
			if u := &rc.Processes[i].UnhashedOpens[j]; procCommPath.MatchString(u.Path) {
				reader, open = &rc.Processes[i], u
			}
		}
	}
	if open == nil || open.Ino == 0 {
		t.Fatalf("no unhashed open of the helper's own comm file with an identity; processes: %d", len(rc.Processes))
	}
	d := procDiagnosticsOf(t, rc)
	// Observed also needs every probe measured and none missed, which a kernel
	// that does not count probe misses (before 6.7) cannot show: the records
	// are asserted below either way, the flag is only logged.
	t.Logf("targetsObserved %v", d.TargetsObserved)
	i := slices.IndexFunc(d.Targets, func(p ProcTarget) bool { return p.Dev == open.Dev && p.Ino == open.Ino })
	if i < 0 {
		t.Fatalf("no target for the open's inode (dev %d ino %d); targets %+v", open.Dev, open.Ino, d.Targets)
	}
	if got := d.Targets[i]; got.TGID != uint32(reader.ProcessID) || got.Ns == 0 || got.Name != "comm" || got.Start == 0 {
		t.Fatalf("target %+v, want the reader (host tgid %d), a namespace, name comm and a start time", got, reader.ProcessID)
	}
}

// A task that renames itself after its exec is a rename in the trace; the
// exec's own naming is not.
func TestEBPF_E2E_RenameAfterExecIsRecorded(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(procRenameE2EHelperEnv, "1")
	rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestProcRenameE2EHelper$"})
	d := procDiagnosticsOf(t, rc)
	if len(d.Renames) == 0 {
		t.Fatalf("no rename in the trace (renamesObserved %v)", d.RenamesObserved)
	}
	for _, r := range d.Renames {
		// The only task that renamed anything is the shell, one process of
		// the trace; cat's and the shell's own exec naming are not renames.
		if r.Tid != r.TGID || r.By != r.TGID {
			t.Errorf("rename %+v: the shell renamed itself, so the renamed task, its tgid and the caller are one", r)
		}
		if !slices.ContainsFunc(rc.Processes, func(p ProcessInfo) bool { return uint32(p.ProcessID) == r.TGID }) {
			t.Errorf("rename %+v names a task that has no record in the trace", r)
		}
	}
}

const procRenameE2EHelperEnv = "CILOCK_PROC_RENAME_E2E_HELPER"

// The traced command of TestEBPF_E2E_RenameAfterExecIsRecorded: this test
// binary run again, writing its own comm file from Go (no shell reads /proc).
func TestProcRenameE2EHelper(t *testing.T) {
	if os.Getenv(procRenameE2EHelperEnv) == "" {
		return // run only by TestEBPF_E2E_RenameAfterExecIsRecorded; a skip would turn the kernel matrix red
	}
	if err := os.WriteFile("/proc/self/comm", []byte("rn-e2e\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A procfs file the build opens through io_uring is answered with the file the
// kernel opened: the open witness sees the open at vfs_open, whichever task ran
// it (the submitter or an io-wq worker), and names the inode. The open itself
// has no open record (an io_uring open is no open syscall: the trace carries
// its own gap for that, TestEBPFIoUringOpensAreAFilesGap), so nothing places
// anything on it, but its record is there for any open that does name the inode.
func TestEBPF_E2E_ProcOpenThroughIoUringIsAnswered(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("io_uring numbers are known for amd64 and arm64")
	}
	dir := t.TempDir()
	for i := 0; i < ioUringOpenN; i++ {
		// The tracee's own comm file, whichever task makes the open.
		if err := os.Symlink("/proc/self/comm", filepath.Join(dir, "uring"+string(rune('0'+i)))); err != nil {
			t.Fatal(err)
		}
	}
	rc := ebpfRace(t, ioUringOpenEnv, dir)
	switch rc.ExitCode {
	case 0:
	case 20:
		t.Skip("io_uring is unavailable to this process (EPERM or ENOSYS)")
	default:
		t.Fatalf("tracee exit %d: the io_uring open sequence failed", rc.ExitCode)
	}
	if rc.Summary == nil || rc.Summary.Diagnostics.Capture == nil || rc.Summary.Diagnostics.Capture.Proc == nil {
		t.Fatal("no diagnostics.capture.proc")
	}
	p := rc.Summary.Diagnostics.Capture.Proc
	self, _ := os.Executable()
	i := slices.IndexFunc(rc.Processes, func(pi ProcessInfo) bool { return filepath.Base(pi.Program) == filepath.Base(self) })
	if i < 0 {
		t.Fatalf("the tracee %s is not a process of the trace", self)
	}
	j := slices.IndexFunc(p.Targets, func(pt ProcTarget) bool { return pt.Name == "comm" && pt.TGID == uint32(rc.Processes[i].ProcessID) })
	if j < 0 {
		t.Fatalf("no target record for the comm file the io_uring opens reached (tracee tgid %d); targets %+v", rc.Processes[i].ProcessID, p.Targets)
	}
}
