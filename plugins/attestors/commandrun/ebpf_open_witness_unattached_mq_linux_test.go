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

// What happens to open(2) and creat(2) where the witness cannot run. Two
// cases, neither of them silent:
//
//   - The eBPF object loads but a witness program (fexit/vfs_open, or
//     fexit/finish_open for atomic_open filesystems) does not attach: the
//     trace carries opens-unwitnessed, a files gap, and never claims files
//     complete. Forced here by skipping each program in turn.
//   - The object does not load at all (RHEL 8's 4.18 lacks BPF task storage,
//     Linux 5.11): cilock traces with ptrace, whose handlers record open(2)
//     and creat(2) themselves, and every ptrace trace carries
//     syscalls-untraced. This is the case the kernel matrix's rocky8 cell
//     exercises; the eBPF witness tests skip there and this one runs.

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Without either witness program the open counts are not a measurement: the
// trace must say so (opens-unwitnessed, files) rather than count zero. Both
// programs are needed: finish_open alone sees a filesystem's atomic_open,
// vfs_open alone sees every other path.
func TestEBPFUnattachedWitnessIsAFilesGap(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("open(2) and creat(2) exist on amd64 only")
	}
	for _, skipped := range []string{"fexit_vfs_open_witness", "fexit_finish_open_witness"} {
		t.Run(skipped, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"openat", "open"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", openCaptureSkip+","+skipped)
			// The witness tests need open(2) and creat(2) unhooked. The fexit and raw
			// tracepoint ranks hook them, so force the kretprobe rank (CILOCK_OPEN_CAPTURE),
			// whose open and creat kprobes the skip list removes.
			t.Setenv("CILOCK_OPEN_CAPTURE", "3")
			rc := ebpfRace(t, openWitnessEnv, dir)
			if rc.ExitCode != 0 {
				t.Fatalf("tracee exit %d", rc.ExitCode)
			}
			d := rc.Summary.Diagnostics
			if d.OpenWitnessAttached {
				t.Fatalf("the witness reports attached with %s skipped", skipped)
			}
			if d.OpenWitnessUnrecorded != 0 || d.OpenWitnessInWindow != 0 {
				t.Errorf("counts from an unattached witness: unrecorded %d, in window %d; want none", d.OpenWitnessUnrecorded, d.OpenWitnessInWindow)
			}
			if _, ok := pnrCoverageHas(rc, GapOpensUnwitnessed); !ok {
				t.Fatalf("no %s gap with %s skipped: the two unhooked opens are lost silently", GapOpensUnwitnessed, skipped)
			}
			if _, ok := pnrCoverageHas(rc, GapOpensUnrecorded); ok {
				t.Errorf("%s claimed a count with no whole witness to count it", GapOpensUnrecorded)
			}
			if dm := rc.Summary.Coverage.Dimensions; dm == nil || dm.Files.Complete {
				t.Errorf("files dimension complete with %s skipped", skipped)
			}
		})
	}
}

// Where cilock traces with ptrace (a kernel that cannot load the eBPF object,
// or CILOCK_TRACE_MODE=ptrace) open(2) and creat(2) are recorded by the
// ptrace handlers, so the hole the witness exists for is not there.
func TestPtraceOpenAndCreatAreRecorded(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("open(2) and creat(2) exist on amd64 only")
	}
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	dir := t.TempDir()
	for _, name := range []string{"openat", "open"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(openWitnessEnv, dir)
	self, _ := os.Executable()
	rc, err := runAutoTraced(t, dir, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != TraceBackendPtrace {
		t.Fatalf("backend %q, want ptrace", rc.resolvedTraceBackend)
	}
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d", rc.ExitCode)
	}
	real, _ := filepath.EvalSymlinks(dir)
	got := recordedOpens(rc)
	for _, name := range []string{"openat", "open", "creat"} {
		if !got[filepath.Join(real, name)] {
			t.Errorf("ptrace did not record the %s file; recorded: %v", name, keysOf(got))
		}
	}
	if _, ok := pnrCoverageHas(rc, GapSyscallsUntraced); !ok {
		t.Errorf("a ptrace trace without %s: its handler set is not complete and the coverage must say so", GapSyscallsUntraced)
	}
}
