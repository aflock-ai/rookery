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

//go:build windows

// jade:ring local

package cilockd

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The state values the classifier reads on every OS are Windows' own.
func TestSCMStateValuesAreWindows(t *testing.T) {
	if scmStateStopped != windows.SERVICE_STOPPED || scmStateRunning != windows.SERVICE_RUNNING || scmStatePaused != windows.SERVICE_PAUSED {
		t.Fatalf("scm states %d/%d/%d, windows %d/%d/%d", scmStateStopped, scmStateRunning, scmStatePaused, windows.SERVICE_STOPPED, windows.SERVICE_RUNNING, windows.SERVICE_PAUSED)
	}
}

// The real service control manager, asked as this account about a service
// that does not exist: "not installed", with the install step, never an
// unreadable or stopped state (#25477).
func TestServiceProcessIDOfAMissingServiceIsNotInstalled(t *testing.T) {
	name := fmt.Sprintf("cilockd-absent-%d", time.Now().UnixNano())
	_, err := serviceProcessID(name)
	if err == nil {
		t.Fatalf("a service named %s exists", name)
	}
	if k := serviceDownKind(err); k != DownNotInstalled {
		t.Fatalf("%v: kind %q, want %q", err, k, DownNotInstalled)
	}
	if _, hint, ok := pipeNotRunning(err); !ok || !strings.Contains(hint, WindowsInstallCommand) {
		t.Errorf("%v: hint %q ok %v", err, hint, ok)
	}
}

// DefaultOwnerChannel's own pre-flight and probe on this machine, as this
// account: whatever state the cilockd service is in, the service control
// manager answers it, so the channel never reads it as unreadable. A
// classification that failed in the Windows wiring shows up here, where the
// relay tests inject their checks.
func TestDefaultOwnerChannelReadsTheRealServiceState(t *testing.T) {
	ch, err := DefaultOwnerChannel(os.Getenv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Noun != NounPipe || ch.Where != OwnerPipeName {
		t.Fatalf("channel %s %s, want the pipe", ch.Noun, ch.Where)
	}
	cerr := ch.Check()
	if cerr != nil && serviceDownKind(cerr) == DownSCMUnreadable {
		t.Fatalf("the service control manager could not be read as this account: %v", cerr)
	}
	t.Logf("cilockd service here: %v", cerr)
	if st, ok := ch.Probe(t.Context()); ok && st.Kind == DownSCMUnreadable {
		t.Fatalf("probe: %+v", st)
	}
}
