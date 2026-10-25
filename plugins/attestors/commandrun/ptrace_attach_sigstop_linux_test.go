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
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// attachStopObserverEnv, when set, makes TestPtraceNewTraceeGetsNoInventedSIGSTOP
// the traced program: it forks a child and waits for it with WUNTRACED, as a
// job-control shell does, and writes what it saw to the named file.
const attachStopObserverEnv = "COMMANDRUN_ATTACH_STOP_OBSERVER"

// A tracee the kernel attaches through PTRACE_O_TRACEFORK, TRACEVFORK or
// TRACECLONE starts with a SIGSTOP pending (include/linux/ptrace.h,
// ptrace_init_task, without PTRACE_SEIZE). It is the kernel's, not the
// program's: a tracer must suppress it. Re-injecting it delivers a real
// SIGSTOP, the child's thread group stops, and its real parent is told so
// (CLD_STOPPED; waitpid with WUNTRACED reports it stopped), for a child
// nobody stopped. Signals the program did not send must never reach it.
func TestPtraceNewTraceeGetsNoInventedSIGSTOP(t *testing.T) {
	if out := os.Getenv(attachStopObserverEnv); out != "" {
		observeChildStops(out)
		return
	}
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "seen")
	t.Setenv(attachStopObserverEnv, out)
	if _, err := runAutoTraced(t, dir, []string{self, "-test.run=^TestPtraceNewTraceeGetsNoInventedSIGSTOP$", "-test.count=1"}); err != nil {
		t.Fatalf("traced observer: %v", err)
	}
	b, err := os.ReadFile(out) //nolint:gosec // test temp file
	if err != nil {
		t.Fatalf("the observer wrote nothing: %v", err)
	}
	if seen := strings.TrimSpace(string(b)); seen != "exited 0" {
		t.Fatalf("the traced program's child: %q; want \"exited 0\" (a stop means the tracer re-delivered the kernel's attach SIGSTOP)", seen)
	}
}

// observeChildStops forks `true` and reports the first thing waitpid(WUNTRACED)
// says about it.
func observeChildStops(out string) {
	truePath := "/bin/true"
	if _, err := os.Stat(truePath); err != nil {
		truePath = "/usr/bin/true"
	}
	seen := "error"
	pid, err := syscall.ForkExec(truePath, []string{"true"}, &syscall.ProcAttr{Files: []uintptr{0, 1, 2}})
	if err == nil {
		var st unix.WaitStatus
		if _, werr := unix.Wait4(pid, &st, unix.WUNTRACED, nil); werr == nil {
			switch {
			case st.Stopped():
				seen = "stopped " + unix.SignalName(st.StopSignal())
				// Let it finish so the trace can end.
				_ = unix.Kill(pid, unix.SIGCONT)
				_, _ = unix.Wait4(pid, &st, 0, nil)
			case st.Exited():
				seen = "exited " + string(rune('0'+st.ExitStatus()))
			}
		}
	}
	_ = os.WriteFile(out, []byte(seen+"\n"), 0o600)
}
