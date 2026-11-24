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

//go:build linux && amd64

package commandrun

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"unsafe"
)

const procOpen2HelperEnv = "CILOCK_PROC_OPEN2_E2E_HELPER"

// The traced command of TestEBPF_E2E_ProcOpenThroughOpen2IsAnswered: it opens
// its own comm file with open(2) (SYS_open), a syscall the amd64 object does not
// hook, and reads it.
func TestProcOpen2E2EHelper(t *testing.T) {
	if os.Getenv(procOpen2HelperEnv) == "" {
		return // run only by TestEBPF_E2E_ProcOpenThroughOpen2IsAnswered; a skip would turn the kernel matrix red
	}
	path := append([]byte("/proc/"+strconv.Itoa(os.Getpid())+"/comm"), 0)
	fd, _, e := syscall.Syscall(syscall.SYS_OPEN, uintptr(unsafe.Pointer(&path[0])), syscall.O_RDONLY, 0)
	if e != 0 {
		t.Fatal(e)
	}
	var b [32]byte
	_, _ = syscall.Read(int(fd), b[:])
	_ = syscall.Close(int(fd))
}

// An open(2) of a procfs file is no hooked open syscall, but the kernel's open
// path is the same, and the witness answers it with the inode it opened.
func TestEBPF_E2E_ProcOpenThroughOpen2IsAnswered(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(procOpen2HelperEnv, "1")
	rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestProcOpen2E2EHelper$"})
	d := procDiagnosticsOf(t, rc)
	i := slices.IndexFunc(rc.Processes, func(pi ProcessInfo) bool { return filepath.Base(pi.Program) == filepath.Base(os.Args[0]) })
	if i < 0 {
		t.Fatalf("the helper %s is not a process of the trace", os.Args[0])
	}
	if !slices.ContainsFunc(d.Targets, func(pt ProcTarget) bool { return pt.Name == "comm" && pt.TGID == uint32(rc.Processes[i].ProcessID) }) {
		t.Fatalf("no target record for the helper's open(2) of its comm file (tgid %d); targets %+v", rc.Processes[i].ProcessID, d.Targets)
	}
}
