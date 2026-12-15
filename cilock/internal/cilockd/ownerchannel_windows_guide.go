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

import "runtime"

// DefaultOwnerChannel is the owner-only door for this process: the named pipe
// of the cilockd service on Windows, the owner's socket elsewhere. uid is the
// effective uid (unused on Windows, where the pipe names its owner itself).
func DefaultOwnerChannel(getenv func(string) string, uid int) (OwnerChannel, error) {
	if runtime.GOOS == goosWindows {
		return pipeChannel(), nil
	}
	s, err := DefaultOwnerSocket(getenv, uid)
	if err != nil {
		return OwnerChannel{}, err
	}
	return SocketChannel(s, uid), nil
}

// The Windows spellings of the commands the instructions name. The daemon
// group is hidden behind CILOCK_EXPERIMENTAL_DAEMON (cli/daemon.go), set here
// for the one command.
const (
	windowsDaemonPrefix     = `$env:CILOCK_EXPERIMENTAL_DAEMON = "1"; cilock daemon `
	WindowsInstallCommand   = windowsDaemonPrefix + "install"
	WindowsUninstallCommand = windowsDaemonPrefix + "uninstall"
	WindowsCheckCommand     = windowsDaemonPrefix + "status"
	WindowsStartCommand     = "net start " + DaemonServiceName
	WindowsContinueCommand  = "net continue " + DaemonServiceName
)

// WindowsStoppedInstructions is for a cilockd service that is installed for this
// account and not running: nothing to install.
const WindowsStoppedInstructions = `cilockd is installed but not running, so this server has no CI tools yet. Do this:
1. Ask the user to start the service from an elevated prompt (starting a Windows service takes administrator rights, which only the user can grant): ` + "`" + WindowsStartCommand + "`" + `. Do not try to elevate or start it any other way. It starts by itself at every boot, so this is only needed after someone stopped it.
2. Check it: call the ` + DownTool + ` tool; its running_now is true once cilockd answers on its pipe.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Why cilockd: CI for this repository runs on this machine with this user's own toolchain, and cilockd is how this agent reaches it. Nothing can be run or signed from this session until it is running; do not look for another way to run or sign the gate.`

// WindowsOtherAccountInstructions is for a cilockd service this account cannot
// use. It never says to install: on a shared machine that would make a second
// service where there is one.
const WindowsOtherAccountInstructions = `cilockd on this machine belongs to another Windows account, so this server has no CI tools for this user. Do this:
1. Do not install or uninstall cilockd: the service installed here serves only the one account that installed it, and this is not that account. Tell the user that.
2. The user can ask the person who installed it, or run this agent as that account. On a machine this user uses alone, the user can install cilockd under their own account instead, after uninstalling the other one with their administrator's agreement.
3. Check it later: call the ` + DownTool + ` tool; running_now is true once this account can reach cilockd. Then reconnect this MCP server or start a new session.
Nothing can be run or signed from this session until then; do not look for another way to run or sign the gate.`

// WindowsUnresponsiveInstructions is for a running service that did not answer
// in time: a retry, not a change of account and not an install.
const WindowsUnresponsiveInstructions = `cilockd is installed and running but did not answer in time, so this server has no CI tools yet. Do this:
1. Wait a few seconds and call the ` + DownTool + ` tool again; its running_now is true once cilockd answers on its pipe. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.)
2. If it keeps timing out, tell the user: the service may be stuck, and restarting it takes an administrator (` + "`net stop cilockd`" + ` then ` + "`" + WindowsStartCommand + "`" + `). Do not install or uninstall it, and do not try another way to run or sign the gate.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.`

// WindowsTransitioningInstructions is for a service the SCM reports starting,
// stopping, pausing or resuming: the state as observed, and a retry. It says
// nothing timed out, since the pipe was not asked.
const WindowsTransitioningInstructions = `cilockd is installed and the Windows service control manager reports it starting, stopping, pausing or resuming, so this server has no CI tools yet. Do this:
1. Wait a few seconds and call the ` + DownTool + ` tool again; its error names the state, and running_now is true once cilockd answers on its pipe. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.) A service that was just started, at boot or by the user, passes through this state.
2. If it stays in that state, tell the user what the error says. Do not install, uninstall or start cilockd, and do not try another way to run or sign the gate.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.`

// WindowsPausedInstructions is for a service the SCM reports paused: it stays
// paused until an administrator resumes it, so the step is to ask for that,
// not to wait, start or install.
const WindowsPausedInstructions = `cilockd is installed and the Windows service control manager reports it paused, so this server has no CI tools yet. A paused service stays paused. Do this:
1. Ask the user to resume the service from an elevated prompt (that takes administrator rights, which only the user can grant): ` + "`" + WindowsContinueCommand + "`" + `. Do not try to elevate, and do not install, uninstall or start it.
2. Check it: call the ` + DownTool + ` tool; its running_now is true once cilockd answers on its pipe.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Nothing can be run or signed from this session until then; do not look for another way to run or sign the gate.`

// WindowsRestartedInstructions is for a service whose process changed while
// this cilock connected: nothing was sent, and a retry reaches the new one.
const WindowsRestartedInstructions = `the cilockd service restarted while this server connected to its pipe, so it sent nothing and has no CI tools yet. Do this:
1. Call the ` + DownTool + ` tool again in a few seconds; running_now is true once cilockd answers on its pipe. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.)
2. If it keeps restarting, tell the user: the service may be crashing. Do not install, uninstall or start cilockd, and do not try another way to run or sign the gate.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.`

// WindowsServiceErrorInstructions is for the service, verified on its own
// pipe, failing the request with a server error and naming no version: not a
// version skew, so nothing is reinstalled.
const WindowsServiceErrorInstructions = `cilockd is installed and running and answers on its pipe, but it failed the request with a server error, so this server has no CI tools yet. Do this:
1. Call the ` + DownTool + ` tool again in a few seconds; its error names the HTTP status, and running_now is true once cilockd answers. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.)
2. If it keeps failing, tell the user the error: restarting the service takes an administrator (` + "`net stop cilockd`" + ` then ` + "`" + WindowsStartCommand + "`" + `). Do not install or uninstall it, and do not try another way to run or sign the gate.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.`

// WindowsUnreadableInstructions is for a service whose state this cilock could
// not read from the service control manager: nothing is known, so nothing is
// installed, started or uninstalled.
const WindowsUnreadableInstructions = `cilock could not read the state of the cilockd service from the Windows service control manager, so this server has no CI tools yet. Do this:
1. Call the ` + DownTool + ` tool again in a few seconds; its error names what the service control manager said, and running_now is true once cilockd answers on its pipe. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.)
2. If it keeps failing, tell the user the error. Do not install, uninstall or start cilockd: whether it is installed or running is not known, and doing so could make a second service or stop someone else's.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Nothing can be run or signed from this session until then; do not look for another way to run or sign the gate.`

// WindowsProtocolInstructions is for the service itself, verified on its own
// pipe, answering with another protocol version: a version skew between this
// cilock and the installed service, not another account.
const WindowsProtocolInstructions = `cilockd is installed and running and answers on its pipe, but it speaks another protocol version than this cilock, so this server has no CI tools yet. Do this:
1. Tell the user that the cilock on PATH and the cilockd service are different versions. They need the same cilock release: update cilock on PATH, or ask the user to reinstall the service from this cilock (` + "`" + WindowsUninstallCommand + "`" + `, then ` + "`" + WindowsInstallCommand + "`" + `, one administrator prompt each). Do not try to elevate or reinstall it yourself.
2. Check it: call the ` + DownTool + ` tool; running_now is true once the two match. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.)
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Nothing can be run or signed from this session until then; do not look for another way to run or sign the gate.`

// WindowsNotTheServiceInstructions is for a pipe whose server is not the
// running service: nothing was sent to it. It is not evidence of another
// account (the service may have restarted between the lookups), so it says
// neither install nor uninstall.
const WindowsNotTheServiceInstructions = `the process serving cilockd's pipe is not the running cilockd service, so this server sent it nothing and has no CI tools yet. Do this:
1. Call the ` + DownTool + ` tool again in a few seconds: if the service was restarting, running_now turns true. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.)
2. If it stays this way, tell the user: another program on this machine holds the pipe name cilockd answers on (` + OwnerPipeName + `). Do not install, uninstall or start cilockd, and do not send anything to that pipe another way.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Nothing can be run or signed from this session until then; do not look for another way to run or sign the gate.`

// windowsFixHint is a doctor row's hint for one kind; "" falls back to the
// channel's FixHint.
func windowsFixHint(kind string) string {
	switch kind {
	case DownUnresponsive:
		return "the service is running but did not answer in time: run `cilock doctor` again; if it keeps timing out an administrator restarts it (`net stop cilockd`, then `" + WindowsStartCommand + "`)"
	case DownStopped:
		return "an administrator starts it: `" + WindowsStartCommand + "`"
	case DownTransitioning:
		return "the service is starting, stopping, pausing or resuming: run `cilock doctor` again in a few seconds"
	case DownPaused:
		return "the service is paused and stays paused: an administrator resumes it with `" + WindowsContinueCommand + "`"
	case DownRestarted:
		return "the service restarted while cilock connected: run `cilock doctor` again; if it keeps restarting, read the service's event log"
	case DownServiceError:
		return "the service failed the request with a server error: run `cilock doctor` again; if it repeats an administrator restarts it (`net stop cilockd`, then `" + WindowsStartCommand + "`)"
	case DownSCMUnreadable:
		return "the service control manager did not say what state cilockd is in: run `cilock doctor` again, and if it repeats read the error above; do not install or uninstall a service whose state is unknown"
	case DownProtocolMismatch:
		return "this cilock and the cilockd service are different versions: update cilock on PATH, or reinstall the service from this cilock (`" + WindowsUninstallCommand + "`, then `" + WindowsInstallCommand + "`)"
	case DownNotTheService:
		return "a process that is not the cilockd service holds its pipe " + OwnerPipeName + ": run `cilock doctor` again; if it repeats, find and stop that program"
	}
	return ""
}

// windowsGuide picks the Windows steps for why cilockd is out of reach.
func windowsGuide(kind string) (string, string) {
	switch kind {
	case DownStopped:
		return WindowsStoppedInstructions, WindowsStartCommand
	case DownOtherAccount, DownPipeRefused:
		return WindowsOtherAccountInstructions, ""
	case DownUnresponsive:
		return WindowsUnresponsiveInstructions, WindowsCheckCommand
	case DownTransitioning:
		return WindowsTransitioningInstructions, WindowsCheckCommand
	case DownPaused:
		return WindowsPausedInstructions, WindowsContinueCommand
	case DownRestarted:
		return WindowsRestartedInstructions, WindowsCheckCommand
	case DownServiceError:
		return WindowsServiceErrorInstructions, WindowsCheckCommand
	case DownSCMUnreadable:
		return WindowsUnreadableInstructions, WindowsCheckCommand
	case DownProtocolMismatch:
		return WindowsProtocolInstructions, WindowsCheckCommand
	case DownNotTheService:
		return WindowsNotTheServiceInstructions, WindowsCheckCommand
	}
	return WindowsDownInstructions, WindowsInstallCommand
}

// WindowsDownInstructions is DownInstructions for Windows: the service is
// installed once, with one administrator prompt the user approves, and nothing
// the agent can do replaces that.
const WindowsDownInstructions = `cilockd is not running, so this server has no CI tools yet. Do this:
1. Ask the user to install the cilockd service, once, from their own PowerShell window (not an elevated one): ` + "`" + WindowsInstallCommand + "`" + `. Windows shows one administrator prompt and only the user can approve it; do not try to approve it, elevate, or install it any other way. After that cilockd starts at every boot and nothing else needs administrator rights. If it is installed but stopped, the user starts it from an elevated prompt: ` + "`" + WindowsStartCommand + "`" + `.
2. Check it: call the ` + DownTool + ` tool; its running_now is true once cilockd answers on its pipe. (` + "`" + WindowsCheckCommand + "`" + ` also reports it.) If the error says access is denied or the pipe is served by another process, this account is not the one cilockd was installed for: the user uninstalls (` + "`" + WindowsUninstallCommand + "`" + `) and installs again from this account.
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Why the administrator prompt: cilockd runs as its own Windows account (NT SERVICE\cilockd), not as the user, so an agent running as the user cannot read its keys or change what it measures, and creating that account and service takes administrator rights. It serves only the account that installed it, on the named pipe ` + OwnerPipeName + ` that no other account can open, and it opens no network port.
Why cilockd: CI for this repository runs on this machine with this user's own toolchain, and cilockd is how this agent reaches it: it relays the platform's tools now and, as that ships, runs the commands this agent chooses for the repository's policy and signs what they find; Pushgate decides whether that meets the policy. Nothing can be run or signed from this session until it is running; do not look for another way to run or sign the gate.`
