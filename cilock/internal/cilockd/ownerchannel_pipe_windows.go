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

package cilockd

import (
	"context"
	"errors"

	"golang.org/x/sys/windows"
)

// ownerPipeURL is how a status row names the pipe.
const ownerPipeURL = "pipe:" + OwnerPipeName

// ProbeOwnerPipe asks whether cilockd answers on its owner pipe, through the
// verified dial. With no cilockd service installed there is no pipe to ask
// (false: the caller may look at the loopback port, where a console-run
// `cilock daemon _serve --listen` would be). With the service installed, every
// other state is an answer: a service this account may not query is not the
// account it serves, a stopped one is stopped, and a running one whose pipe
// refuses this account or is served by another process is a failed state.
func ProbeOwnerPipe(ctx context.Context) (ListenerState, bool) {
	st := ListenerState{URL: ownerPipeURL}
	_, err := serviceProcessID(DaemonServiceName)
	switch {
	case err == nil:
		st = probeOwnerOverConn(ctx, st, DialOwnerPipeVerified)
		return st, true
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return st, false
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		st.Status, st.State, st.Kind = statusFail, "refused", DownOtherAccount
		st.Detail = "the cilockd service is installed and this account may not query it: cilockd serves only the account that installed it"
	default:
		st.Status, st.State, st.Detail, st.Kind = statusFail, stateNotListening, err.Error(), DownStopped
	}
	return st, true
}

// pipeChannel is the cilockd service's owner pipe as a channel. Check asks the
// service control manager, which every signed-in user may; the pipe's own
// verified dial (the server's pid is the service's) is the check that
// matters, and Dial makes it on every connection.
func pipeChannel() OwnerChannel {
	return OwnerChannel{
		Where: OwnerPipeName, Noun: NounPipe,
		Check:        func() error { _, err := serviceProcessID(DaemonServiceName); return err },
		NotRunning:   func(err error) (string, bool) { return err.Error(), true },
		Dial:         DialOwnerPipeVerified,
		Probe:        ProbeOwnerPipe,
		Instructions: WindowsDownInstructions,
		Guide:        windowsGuide,
		AbsentKind:   DownNotInstalled,
		FixHintFor: func(kind string) string {
			if kind == DownUnresponsive {
				return "the service is running but did not answer in time: run `cilock doctor` again; if it keeps timing out an administrator restarts it (`net stop cilockd`, then `" + WindowsStartCommand + "`)"
			}
			return ""
		},
		StartHint:    "install it once with `" + WindowsInstallCommand + "` (one administrator prompt)",
		StartCommand: WindowsInstallCommand,
		CheckCommand: WindowsCheckCommand,
		Checked:      "checked: the pipe's server is the running cilockd service, and this account is the one it serves",
		FixHint:      "if the service is stopped, an administrator starts it (`" + WindowsStartCommand + "`); otherwise cilockd serves only the account that installed it: run as that account, or uninstall (`" + WindowsUninstallCommand + "`) and install from this one",
	}
}
