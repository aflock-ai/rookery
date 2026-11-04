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

// Wait statuses as wait4 encodes them.
var (
	syscallStopStatus = unix.WaitStatus((int(unix.SIGTRAP)|0x80)<<8 | 0x7f)
	exitEventStatus   = unix.WaitStatus((unix.PTRACE_EVENT_EXIT<<8|int(unix.SIGTRAP))<<8 | 0x7f)
	exitedStatus      = unix.WaitStatus(0)
	killedStatus      = unix.WaitStatus(int(unix.SIGKILL))
	signalStopStatus  = unix.WaitStatus(int(unix.SIGCHLD)<<8 | 0x7f)
)

// A sibling's exit_group SIGKILLs every thread of a Go or JVM build, and a
// thread whose syscall stop the tracer has not served yet leaves that stop
// unread: its report is still queued, and the thread is at PTRACE_EVENT_EXIT.
// Every such stop counted as lost, about 3.5 per go-build run under ptrace,
// though a thread killed at a syscall's entry never runs it and an exit stop
// of a call the tracer records nothing for loses nothing.
func TestALostStopCostsOnlyWhatTheTracerWouldHaveRecorded(t *testing.T) {
	type report struct {
		pid    int
		status unix.WaitStatus
	}
	for _, tc := range []struct {
		name string
		// inSyscall and records: the thread's state before the unread stop.
		inSyscall, records bool
		skipped            bool // an io_uring call the tracer is skipping
		twice              bool // a second unread stop before any report
		next               []report
		wantLost, wantNone uint64
	}{
		{name: "exit of a call recording nothing", inSyscall: true, wantNone: 1},
		{name: "exit of a call that records", inSyscall: true, records: true, wantLost: 1},
		{name: "exit of a skipped io_uring call", inSyscall: true, skipped: true, wantLost: 1},
		{name: "entry, then the thread's exit stop", next: []report{{7, exitEventStatus}}, wantNone: 1},
		{name: "entry, then the thread exited", next: []report{{7, exitedStatus}}, wantNone: 1},
		{name: "entry, then the thread was killed", next: []report{{7, killedStatus}}, wantNone: 1},
		{name: "entry, then a syscall stop", next: []report{{7, syscallStopStatus}}, wantLost: 1},
		{name: "entry, then a signal stop", next: []report{{7, signalStopStatus}}, wantLost: 1},
		{name: "entry, another thread's death is not this one's", next: []report{{8, exitEventStatus}, {7, syscallStopStatus}}, wantLost: 1},
		{name: "entry, never seen again", wantLost: 1},
		{name: "entry, then another unread stop", next: nil, twice: true, wantLost: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &ptraceContext{}
			if tc.skipped {
				p.ioUringSkipped = map[int]unix.Errno{7: unix.ENOSYS}
			}
			p.lostStop(7, tc.records, tc.inSyscall)
			if tc.twice {
				p.lostStop(7, false, false)
			}
			for _, r := range tc.next {
				p.resolveLostStop(r.pid, r.status)
			}
			p.settleLostStops()
			if p.syscallStopsLost != tc.wantLost || p.syscallStopsUnneeded != tc.wantNone {
				t.Fatalf("lost %d, unneeded %d; want lost %d, unneeded %d",
					p.syscallStopsLost, p.syscallStopsUnneeded, tc.wantLost, tc.wantNone)
			}
		})
	}
}

// The loop returns at the root's exit report with other reports possibly
// still queued; a held stop whose thread's death is among them cost nothing.
func TestAHeldLostStopIsSettledByAQueuedReport(t *testing.T) {
	p := &ptraceContext{}
	p.lostStop(7, false, false)
	p.lostStop(9, false, false)
	p.stopQueue = []stopReport{{pid: 7, status: exitEventStatus}}
	p.settleLostStops()
	if p.syscallStopsLost != 1 || p.syscallStopsUnneeded != 1 {
		t.Fatalf("lost %d, unneeded %d; want 1 and 1", p.syscallStopsLost, p.syscallStopsUnneeded)
	}
}
