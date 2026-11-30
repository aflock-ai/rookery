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

package commandrun

import (
	"testing"

	"golang.org/x/sys/unix"
)

// On a kernel that does not report syscall entry/exit (Linux before 5.3), the
// tracer alternates each thread's stops itself. These cover that bookkeeping;
// the classification from the kernel's event message needs a live tracee.

func TestTrackedSyscallStopsAlternatePerThread(t *testing.T) {
	p := &ptraceContext{syscallStops: syscallStopsTracked}
	want := []struct {
		pid   int
		entry bool
	}{
		{100, true}, {101, true}, {100, false}, {100, true}, {101, false}, {100, false},
	}
	for i, w := range want {
		if got, err := p.syscallStopIsEntry(w.pid); err != nil || got != w.entry {
			t.Fatalf("stop %d (pid %d): entry=%v err=%v, want entry=%v", i, w.pid, got, err, w.entry)
		}
	}
}

func TestTrackedSyscallStopAfterExecIsTheExit(t *testing.T) {
	p := &ptraceContext{syscallStops: syscallStopsTracked}
	if !p.trackedSyscallStop(200) {
		t.Fatal("first stop of a thread must be an entry")
	}
	// A non-leader (201) entered execve; the exec moves it to the leader's tid.
	p.trackedSyscallStop(201)
	p.markReaped(201)
	p.noteExecStop(200)
	if p.trackedSyscallStop(200) {
		t.Fatal("the stop after PTRACE_EVENT_EXEC must be the execve's exit")
	}
	if _, ok := p.inSyscall[201]; ok {
		t.Fatal("a reaped tid must not keep in-syscall state")
	}
}

func TestReportedSyscallStopsDoNotTrack(t *testing.T) {
	p := &ptraceContext{syscallStops: syscallStopsReported}
	p.noteExecStop(300)
	if len(p.inSyscall) != 0 {
		t.Fatal("noteExecStop must not keep state when the kernel reports entry/exit")
	}
}

// The source is decided by asking the kernel, not by reading the event message:
// before 5.3 that message is whatever the last ptrace event left, and the
// tracee inherits its creator's at fork, so a stale 1 or 2 read as "reported"
// and every later stop was lost. PTRACE_GET_SYSCALL_INFO exists exactly from
// 5.3, so EIO from it means the kernel does not report.
func TestSyscallStopSourceIsDecidedByProbe(t *testing.T) {
	for _, tc := range []struct {
		name      string
		op        uint8
		err       error
		wantErr   bool
		wantEntry bool
		want      syscallStopSource
	}{
		{name: "pre-5.3 kernel: no such request", err: unix.EIO, wantEntry: true, want: syscallStopsTracked},
		{name: "5.3+ kernel at an entry", op: unix.PTRACE_SYSCALL_INFO_ENTRY, wantEntry: true, want: syscallStopsReported},
		{name: "5.3+ kernel at an exit", op: unix.PTRACE_SYSCALL_INFO_EXIT, wantEntry: false, want: syscallStopsReported},
		{name: "tracee gone", err: unix.ESRCH, wantErr: true, want: syscallStopsUnknown},
		{name: "not a syscall stop", op: unix.PTRACE_SYSCALL_INFO_NONE, wantErr: true, want: syscallStopsUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &ptraceContext{
				syscallInfoOp: func(int) (uint8, error) { return tc.op, tc.err },
				// Once the probe says the kernel reports, the stop's ABI is read too.
				syscallInfo: func(int) (syscallStopInfo, error) { return syscallStopInfo{op: tc.op}, tc.err },
			}
			entry, err := p.syscallStopIsEntry(400)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if p.syscallStops != tc.want {
				t.Fatalf("source = %d, want %d", p.syscallStops, tc.want)
			}
			if err == nil && entry != tc.wantEntry {
				t.Fatalf("entry = %v, want %v", entry, tc.wantEntry)
			}
		})
	}
}

// Once tracked, the event message is never consulted again; once reported, the
// probe never runs again.
func TestSyscallStopSourceIsDecidedOnce(t *testing.T) {
	probes := 0
	p := &ptraceContext{syscallInfoOp: func(int) (uint8, error) { probes++; return 0, unix.EIO }}
	for i := 0; i < 4; i++ {
		if _, err := p.syscallStopIsEntry(500); err != nil {
			t.Fatal(err)
		}
	}
	if probes != 1 {
		t.Fatalf("probed %d times, want once", probes)
	}
}
