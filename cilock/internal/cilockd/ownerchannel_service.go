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

package cilockd

import (
	"errors"
	"fmt"
)

// What the service control manager said about the cilockd service. On Windows
// serviceProcessID wraps one of these into its error. errSCMUnreadable is an
// SCM that failed to answer, tagged where it failed so a caller that reads
// the SCM twice keeps it as read; an error that carries none of these is
// unreadable too. Neither is ever taken for "not installed" or "stopped"
// (#25477, #25520).
var (
	errServiceAbsent  = errors.New("the cilockd service is not installed")
	errServiceStopped = errors.New("the cilockd service is installed and stopped")
	errServiceBetween = errors.New("the cilockd service is starting, stopping, pausing or resuming")
	errServicePaused  = errors.New("the cilockd service is paused")
	errServiceDenied  = errors.New("this account may not query the cilockd service")
	errSCMUnreadable  = errors.New("the service control manager did not give the cilockd service's state")
)

// The SERVICE_STOPPED, SERVICE_RUNNING and SERVICE_PAUSED values of
// SERVICE_STATUS_PROCESS.CurrentState (winsvc.h). A Windows test holds them
// equal to golang.org/x/sys/windows.
const (
	scmStateStopped uint32 = 1
	scmStateRunning uint32 = 4
	scmStatePaused  uint32 = 7
)

// serviceStateErr is the error for a service the SCM reports in state with
// process pid: nil only for a running service that has a process.
func serviceStateErr(state, pid uint32) error {
	switch {
	case state == scmStateRunning && pid != 0:
		return nil
	case state == scmStateRunning:
		return fmt.Errorf("%w: it reports the service running with no process id", errSCMUnreadable)
	case state == scmStateStopped:
		return errServiceStopped
	case state == scmStatePaused:
		return errServicePaused
	}
	return fmt.Errorf("%w (state %d)", errServiceBetween, state)
}

// pipeServerErr is the verified dial's verdict on the process serving the
// pipe, given the service's process read before and after the pipe's own
// report: nil only when all three agree. A server that is one of two
// different service processes is a restart, retried; any other server is not
// the service (#25520).
func pipeServerErr(name string, server, before, after uint32) error {
	switch {
	case server == before && server == after:
		return nil
	case before != after && (server == before || server == after):
		return fmt.Errorf("the cilockd service's process changed from %d to %d while connecting to %s (its server is %d): refusing to send anything; try again: %w", before, after, name, server, ErrServiceRestarted)
	}
	return fmt.Errorf("the pipe %s is served by process %d, not the cilockd service (%d, %d): refusing to send anything: %w", name, server, before, after, ErrNotTheService)
}

// serviceDownKind is why the cilockd service is out of reach, read from
// serviceProcessID's error. An error it cannot place is DownSCMUnreadable.
func serviceDownKind(err error) string {
	switch {
	case errors.Is(err, errServiceAbsent):
		return DownNotInstalled
	case errors.Is(err, errServiceStopped):
		return DownStopped
	case errors.Is(err, errServiceBetween):
		return DownTransitioning
	case errors.Is(err, errServicePaused):
		return DownPaused
	case errors.Is(err, errServiceDenied):
		return DownOtherAccount
	}
	return DownSCMUnreadable
}

// isServiceState is whether err carries what the SCM reported, a failure to
// answer included.
func isServiceState(err error) bool {
	for _, e := range []error{errServiceAbsent, errServiceStopped, errServiceBetween, errServicePaused, errServiceDenied, errSCMUnreadable} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// pipeNotRunning is the pipe channel's NotRunning: the step for a service that
// is not installed, stopped, or between states. A service this account may not
// query, or an SCM that could not be read, is not "not running": the relay
// refuses it and names the error (#25477).
func pipeNotRunning(err error) (detail, hint string, ok bool) {
	switch serviceDownKind(err) {
	case DownNotInstalled:
		return err.Error(), "install it once with `" + WindowsInstallCommand + "` (one administrator prompt)", true
	case DownStopped:
		return err.Error(), "an administrator starts it with `" + WindowsStartCommand + "`; do not install it again", true
	case DownTransitioning:
		return err.Error(), "try again in a few seconds; `" + WindowsCheckCommand + "` reports its state", true
	case DownPaused:
		return err.Error(), "it stays paused until an administrator resumes it with `" + WindowsContinueCommand + "`; do not install it again", true
	}
	return "", "", false
}

// stateUnreadable is a status row for a service whose state the service
// control manager did not give: a failed answer, never "stopped".
const stateUnreadable = "unreadable"

// serviceDownState is the status row for a service serviceProcessID gave no
// process for; false when no service is installed, so the caller may look at
// the loopback port. Every other error is a failed answer of its own kind.
func serviceDownState(st ListenerState, err error) (ListenerState, bool) {
	kind := serviceDownKind(err)
	st.Status, st.Kind, st.State, st.Detail = statusFail, kind, stateNotListening, err.Error()
	switch kind {
	case DownNotInstalled:
		return ListenerState{URL: st.URL}, false
	case DownOtherAccount:
		st.State = stateRefused
		st.Detail = "the cilockd service is installed and this account may not query it: cilockd serves only the account that installed it"
	case DownSCMUnreadable:
		st.State = stateUnreadable
		st.Detail = "could not read the cilockd service's state: " + err.Error()
	}
	return st, true
}
