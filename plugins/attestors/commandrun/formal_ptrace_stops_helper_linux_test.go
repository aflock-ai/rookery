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
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The hand-written half of formal_ptrace_stops_leangen_linux_test.go
// (formal/ptrace-stops): it builds the wait status and siginfo the kernel
// reports for a model stop and asks the real resumeSignal what to resume with.

type formalPtraceStopCase struct {
	name       string
	kind       string // syscall, event:<name>, signal:<SIGNAME>
	origin     string // program, attach, group
	root       bool
	taken      bool
	anyResume  bool
	wantResume int
}

const formalStopTid = 4243

var formalStopEvents = map[string]int{
	"fork": unix.PTRACE_EVENT_FORK, "vfork": unix.PTRACE_EVENT_VFORK, "clone": unix.PTRACE_EVENT_CLONE,
	"exec": unix.PTRACE_EVENT_EXEC, "exit": unix.PTRACE_EVENT_EXIT,
}

// formalStopStatus is the wait status the kernel reports for a stop: the stop
// signal in bits 8-15 over 0x7f, and a PTRACE_EVENT in bits 16-23.
func formalStopStatus(t *testing.T, kind string) unix.WaitStatus {
	t.Helper()
	switch {
	case kind == "syscall":
		return unix.WaitStatus((int(unix.SIGTRAP)|0x80)<<8 | 0x7f)
	case strings.HasPrefix(kind, "event:"):
		ev, ok := formalStopEvents[strings.TrimPrefix(kind, "event:")]
		if !ok {
			t.Fatalf("unknown event %q", kind)
		}
		return unix.WaitStatus((ev<<8|int(unix.SIGTRAP))<<8 | 0x7f)
	case strings.HasPrefix(kind, "signal:"):
		sig := unix.SignalNum(strings.TrimPrefix(kind, "signal:"))
		if sig == 0 {
			t.Fatalf("unknown signal %q", kind)
		}
		return unix.WaitStatus(int(sig)<<8 | 0x7f)
	}
	t.Fatalf("unknown kind %q", kind)
	return 0
}

func runFormalPtraceStops(t *testing.T, cases []formalPtraceStopCase) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := formalStopStatus(t, tc.kind)
			if !st.Stopped() {
				t.Fatalf("status %#x is not a stop", uint32(st))
			}
			p := &ptraceContext{parentPid: formalStopTid + 1}
			if tc.root {
				p.parentPid = formalStopTid
			}
			if tc.taken {
				p.attachStopTaken = map[int]bool{formalStopTid: true}
			}
			asked := false
			p.stopSiginfo = func(tid int) (int32, int32, bool) {
				asked = true
				if tid != formalStopTid {
					t.Errorf("siginfo asked for tid %d, want %d", tid, formalStopTid)
				}
				switch tc.origin {
				case "group": // a group-stop has no siginfo (PTRACE_GETSIGINFO: EINVAL)
					return 0, 0, false
				case "attach": // no queued siginfo: SI_USER from pid 0
					return siUser, 0, true
				}
				return siUser, 4242, true // kill(2) from pid 4242
			}
			got := p.resumeSignal(formalStopTid, st)
			if !tc.anyResume && got != tc.wantResume {
				t.Errorf("resumed with %d, want %d: the program would receive a signal it was not sent, or lose one it was", got, tc.wantResume)
			}
			if asked && !strings.HasPrefix(tc.kind, "signal:SIGSTOP") {
				t.Errorf("read the siginfo of a %s stop; only a SIGSTOP can be the attach stop", tc.kind)
			}
		})
	}
}
