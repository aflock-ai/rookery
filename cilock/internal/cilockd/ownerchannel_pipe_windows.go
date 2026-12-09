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
)

// ownerPipeURL is how a status row names the pipe.
const ownerPipeURL = "pipe:" + OwnerPipeName

// ProbeOwnerPipe asks whether cilockd answers on its owner pipe, through the
// verified dial. With no cilockd service installed there is no pipe to ask
// (false: the caller may look at the loopback port, where a console-run
// `cilock daemon _serve --listen` would be). With the service installed, every
// other state is an answer: a service this account may not query is not the
// account it serves, a stopped one is stopped, one between states is retried,
// a running one whose pipe refuses this account or is served by another
// process is a failed state, and an SCM error it cannot place is unreadable,
// never stopped (#25477).
func ProbeOwnerPipe(ctx context.Context) (ListenerState, bool) {
	st := ListenerState{URL: ownerPipeURL}
	_, err := serviceProcessID(DaemonServiceName)
	if err == nil {
		return probeOwnerOverConn(ctx, st, DialOwnerPipeVerified), true
	}
	return serviceDownState(st, err)
}

// pipeChannel is the cilockd service's owner pipe as a channel. Check asks the
// service control manager, which every signed-in user may; the pipe's own
// verified dial (the server's pid is the service's) is the check that
// matters, and Dial makes it on every connection.
func pipeChannel() OwnerChannel {
	return OwnerChannel{
		Where: OwnerPipeName, Noun: NounPipe,
		Check:        func() error { _, err := serviceProcessID(DaemonServiceName); return err },
		NotRunning:   pipeNotRunning,
		Dial:         DialOwnerPipeVerified,
		Probe:        ProbeOwnerPipe,
		Instructions: WindowsDownInstructions,
		Guide:        windowsGuide,
		AbsentKind:   DownNotInstalled,
		FixHintFor:   windowsFixHint,
		StartHint:    "`" + WindowsCheckCommand + "` reports why",
		StartCommand: WindowsInstallCommand,
		CheckCommand: WindowsCheckCommand,
		Checked:      "checked: the pipe's server is the running cilockd service, and this account is the one it serves",
		FixHint:      "if the service is stopped, an administrator starts it (`" + WindowsStartCommand + "`); otherwise cilockd serves only the account that installed it: run as that account, or uninstall (`" + WindowsUninstallCommand + "`) and install from this one",
	}
}
