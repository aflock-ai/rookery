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

// jade:ring local

package cilockd

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Every state the service control manager can report maps to one answer, and
// only a running service with a process is no error (#25477).
func TestServiceStateErrForEveryState(t *testing.T) {
	for state := uint32(0); state <= 8; state++ {
		for _, pid := range []uint32{0, 4242} {
			err := serviceStateErr(state, pid)
			kind := ""
			if err != nil {
				kind = serviceDownKind(err)
			}
			var want string
			switch {
			case state == scmStateRunning && pid != 0:
				want = ""
			case state == scmStateRunning:
				want = DownSCMUnreadable
			case state == scmStateStopped:
				want = DownStopped
			default:
				want = DownTransitioning
			}
			if kind != want {
				t.Errorf("state %d pid %d: kind %q (%v), want %q", state, pid, kind, err, want)
			}
		}
	}
}

// Not installed, installed and stopped, and could not read the SCM are three
// answers; an error the classifier cannot place is never "not installed" or
// "stopped", the two that tell a user to install or start something.
func TestServiceDownKindTellsTheStatesApart(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("open: %w", errServiceAbsent), DownNotInstalled},
		{errServiceStopped, DownStopped},
		{fmt.Errorf("%w (state 2)", errServiceBetween), DownTransitioning},
		{fmt.Errorf("open: %w", errServiceDenied), DownOtherAccount},
		{errors.New("OpenSCManager: The RPC server is unavailable."), DownSCMUnreadable},
		{errors.New("Access is denied."), DownSCMUnreadable},
		{fmt.Errorf("query: %w", errors.New("The handle is invalid.")), DownSCMUnreadable},
	}
	for _, c := range cases {
		if got := serviceDownKind(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

// The relay's pre-flight answer for each service state: install only when it
// is not installed, start only when it is stopped, and an SCM it could not
// read is a refusal that names the error and tells no one to install.
func TestPipeNotRunningHintsFollowTheState(t *testing.T) {
	cases := []struct {
		err           error
		ok            bool
		must, mustNot []string
	}{
		{fmt.Errorf("x: %w", errServiceAbsent), true, []string{WindowsInstallCommand}, []string{WindowsStartCommand}},
		{errServiceStopped, true, []string{WindowsStartCommand}, []string{"daemon install"}},
		{fmt.Errorf("%w (state 2)", errServiceBetween), true, []string{"again"}, []string{"daemon install", WindowsStartCommand}},
		{fmt.Errorf("x: %w", errServiceDenied), false, nil, nil},
		{errors.New("OpenSCManager: The RPC server is unavailable."), false, nil, nil},
	}
	for _, c := range cases {
		detail, hint, ok := pipeNotRunning(c.err)
		if ok != c.ok {
			t.Errorf("%v: not-running %v, want %v", c.err, ok, c.ok)
			continue
		}
		if !ok {
			if hint != "" || detail != "" {
				t.Errorf("%v: a refusal carries a hint %q / %q", c.err, detail, hint)
			}
			continue
		}
		for _, m := range c.must {
			if !strings.Contains(hint, m) {
				t.Errorf("%v: hint %q lacks %q", c.err, hint, m)
			}
		}
		for _, m := range c.mustNot {
			if strings.Contains(hint, m) {
				t.Errorf("%v: hint %q carries %q", c.err, hint, m)
			}
		}
	}
}

// An SCM this cilock could not read gets its own steps: no install, no start,
// no uninstall, and the check command (#25477).
func TestWindowsGuideForAnUnreadableSCM(t *testing.T) {
	ins, cmd := windowsGuide(DownSCMUnreadable)
	if cmd != WindowsCheckCommand {
		t.Errorf("command %q", cmd)
	}
	for _, m := range []string{WindowsInstallCommand, WindowsStartCommand, WindowsUninstallCommand} {
		if strings.Contains(ins, m) {
			t.Errorf("the unreadable-SCM steps carry %q", m)
		}
	}
	if !strings.Contains(ins, "could not read") {
		t.Errorf("the steps do not say the state could not be read: %q", ins)
	}
}

// A status row for a service with no process: absent is no row (the caller
// may look at the port), and an error the classifier cannot place is a failed
// "unreadable" answer, never stopped and never the other-account text.
func TestServiceDownStateNeverReadsAnUnknownErrorAsStopped(t *testing.T) {
	if _, ok := serviceDownState(ListenerState{URL: "pipe:x"}, fmt.Errorf("x: %w", errServiceAbsent)); ok {
		t.Error("an absent service made a row")
	}
	st, ok := serviceDownState(ListenerState{URL: "pipe:x"}, errors.New("The RPC server is unavailable."))
	if !ok || st.Status != statusFail || st.State != stateUnreadable || st.Kind != DownSCMUnreadable || !strings.Contains(st.Detail, "RPC server") {
		t.Errorf("an unreadable SCM: %+v", st)
	}
	st, _ = serviceDownState(ListenerState{URL: "pipe:x"}, errServiceStopped)
	if st.Kind != DownStopped || st.State != stateNotListening {
		t.Errorf("a stopped service: %+v", st)
	}
}

// A doctor row's hint follows the kind: a stopped service is started, and a
// state this cilock could not tie to an install (unreadable, another
// process on the pipe) never says to install, uninstall or start (#25477).
func TestWindowsFixHintForEveryKind(t *testing.T) {
	if h := windowsFixHint(DownStopped); !strings.Contains(h, WindowsStartCommand) || strings.Contains(h, "install") {
		t.Errorf("stopped: %q", h)
	}
	for _, k := range []string{DownSCMUnreadable, DownNotTheService} {
		h := windowsFixHint(k)
		if h == "" || strings.Contains(h, WindowsInstallCommand) || strings.Contains(h, WindowsUninstallCommand) || strings.Contains(h, WindowsStartCommand) {
			t.Errorf("%s: %q", k, h)
		}
	}
	if h := windowsFixHint(DownProtocolMismatch); !strings.Contains(h, "different versions") {
		t.Errorf("protocol mismatch: %q", h)
	}
	if h := windowsFixHint(DownOtherAccount); h != "" {
		t.Errorf("other account falls back to the channel's hint, got %q", h)
	}
}
