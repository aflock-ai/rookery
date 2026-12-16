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

package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// The caller's view of cilockd: stable names under one prefix, so a prompt
// rule over daemon-* covers all of them (docs/design/cilockd/cilockd-ux.md, the
// `cilock doctor` row; daemon-login-service is #25858's). `cilock daemon
// status` is the daemon's view of itself and has its own names.
const (
	checkNameDaemonReachable           = "daemon-reachable"
	checkNameDaemonLoginService        = "daemon-login-service"
	checkNameDaemonIdentitySelftest    = "daemon-identity-selftest"
	checkNameDaemonCallerRegistered    = "daemon-caller-registered"
	checkNameDaemonAgentPrincipal      = "daemon-agent-principal"
	checkNameDaemonDeviceIdentity      = "daemon-device-identity"
	checkNameDaemonCustody             = "daemon-custody"
	checkNameDaemonWorkspaceRegistered = "daemon-workspace-registered"
	checkNameDaemonUIDSeparation       = "daemon-uid-separation"
)

// daemonCheckNames is every daemon row, in report order. A row is reported,
// never dropped (ux: "`skip` is reported, never dropped").
var daemonCheckNames = []string{
	checkNameDaemonReachable,
	checkNameDaemonLoginService,
	checkNameDaemonIdentitySelftest,
	checkNameDaemonCallerRegistered,
	checkNameDaemonAgentPrincipal,
	checkNameDaemonDeviceIdentity,
	checkNameDaemonCustody,
	checkNameDaemonWorkspaceRegistered,
	checkNameDaemonUIDSeparation,
}

// daemonProbeAddr is where doctor looks for cilockd. A variable only so the
// clean-machine test can point it at a closed port.
var daemonProbeAddr = cilockd.ListenAddr

// daemonProbeTimeout covers Windows, where a connect to a closed loopback port
// is refused only after the stack's SYN retries (about two seconds).
const daemonProbeTimeout = 5 * time.Second

// daemonChecks reports the daemon rows. Only daemon-reachable is measured:
// this cilock has no client for the daemon's status or identity tools, so
// every other row is skip with the reason, and none of them can fail a
// machine whose signing does not go through a daemon.
func daemonChecks(ctx context.Context, addr string) []DoctorCheck {
	reach, port := probeDaemonOwnerFirst(ctx, addr)
	var behind string
	switch port {
	case portAnswered:
		behind = "this cilock has no client for the daemon's status tool yet"
	case portRefused:
		behind = "no daemon answers " + addr + ", so there is nothing to ask"
	default:
		behind = "whether a daemon answers " + addr + " could not be read (see " + checkNameDaemonReachable + "), and this cilock has no client to ask one"
	}
	notEnrolled := "this cilock does not enroll through a daemon; `cilock run` signs in-process with today's identity"
	return []DoctorCheck{
		reach,
		loginServiceCheck(),
		{Name: checkNameDaemonIdentitySelftest, Status: doctorSkip, Detail: "the caller-identity self-test runs inside the daemon: " + behind},
		{Name: checkNameDaemonCallerRegistered, Status: doctorSkip, Detail: notEnrolled},
		{Name: checkNameDaemonAgentPrincipal, Status: doctorSkip, Detail: notEnrolled},
		{Name: checkNameDaemonDeviceIdentity, Status: doctorSkip, Detail: "no device key is held by a daemon on this machine's signing path: " + behind},
		{Name: checkNameDaemonCustody, Status: doctorSkip, Detail: "no key is in daemon custody; the signing key is wherever `cilock run` finds it today"},
		{Name: checkNameDaemonWorkspaceRegistered, Status: doctorSkip, Detail: notEnrolled},
		{Name: checkNameDaemonUIDSeparation, Status: doctorSkip, Detail: "the signer runs as the caller's own uid; uid separation exists only once a daemon signs: " + behind},
	}
}

// loginServiceCheck is the daemon-login-service row for this user and
// machine; a variable only so the other doctor tests do not read the host's
// real launchd or systemd.
var loginServiceCheck = doctorLoginService

// loginServiceRow is daemon-login-service: whether `cilock daemon install`'s
// file is at s.Path() and whether launchd or the systemd user manager loads the
// service from it. It only reads. A machine without the service is skip, as
// every daemon row is on a machine that signs in-process; install's own file,
// loaded from there, passes; anything else warns, and the install hint is
// given only where install would act.
func loginServiceRow(s cilockd.UserService, ops cilockd.ServiceOps) DoctorCheck {
	c := DoctorCheck{Name: checkNameDaemonLoginService, Status: doctorWarn}
	manager := s.Manager()
	if manager == "" {
		c.Status, c.Detail = doctorSkip, "cilock daemon install has no login service on "+s.GOOS
		return c
	}
	if err := s.Validate(); err != nil {
		c.Detail = "could not name this user's login service: " + err.Error()
		return c
	}
	path := s.Path()
	st, err := s.Status(ops)
	switch {
	case st.Foreign != nil:
		c.Detail = st.Foreign.Error()
	case err == nil && st.LoadedFrom != "" && st.LoadedFrom != path:
		c.Detail = manager + " loads cilockd from " + st.LoadedFrom + ", not " + path + ", the file cilock daemon install writes, so that service is not this install's"
	case !st.Installed && err == nil && st.LoadedFrom == path:
		c.Detail = manager + " still has cilockd loaded from " + path + ", but there is no file there now"
		c.Hint = "`" + cilockd.UninstallCommand + "` stops it"
	case !st.Installed:
		c.Status = doctorSkip
		c.Detail = "cilockd is not installed as a login service for this user (no " + path + "); `" + cilockd.StartCommand + "` starts it by hand"
		if err != nil {
			// The install needs the manager that could not be asked.
			c.Detail += "; " + manager + " could not be asked whether it has cilockd loaded: " + err.Error()
		} else {
			c.Hint = "to start cilockd at every login: `" + cilockd.InstallCommand + "`"
		}
	default:
		return installedServiceRow(c, path, manager, st, err)
	}
	return c
}

// installedServiceRow is daemon-login-service for install's own file at path:
// whether the manager loads it and starts it at login.
func installedServiceRow(c DoctorCheck, path, manager string, st cilockd.UserServiceStatus, err error) DoctorCheck {
	switch {
	// The manager answered where it loads the service from; only the disable
	// state is unknown, so the confirmed load state is kept (#25937).
	case errors.Is(err, cilockd.ErrEnablementUnreadable) && st.LoadedFrom == "":
		c.Detail = path + " is installed, but " + manager + " has not loaded it, so cilockd does not start from it; " + err.Error()
		c.Hint = "`" + cilockd.InstallCommand + "` loads it again"
	case errors.Is(err, cilockd.ErrEnablementUnreadable):
		c.Detail = path + " is installed and " + manager + " loads cilockd from it, but " + err.Error() + ", so whether it starts at the next login is not known"
		c.Hint = "run `cilock doctor` again"
	case err != nil:
		c.Detail = path + " is installed, but whether " + manager + " loads it could not be read: " + err.Error()
		c.Hint = "run `cilock doctor` again"
	case st.LoadedFrom == "" && st.Disabled:
		// Install's bootstrap of a disabled label fails on macOS, so the
		// enable comes first (#25937).
		c.Detail = path + " is installed, but " + manager + " has not loaded it and lists it as disabled (" + st.DisabledHow + "), so cilockd does not start at login"
		c.Hint = "`" + st.Enable + "` starts it at every login again"
		if st.Enable != cilockd.InstallCommand {
			c.Hint = "`" + st.Enable + "`, then `" + cilockd.InstallCommand + "`, starts it now and at every login"
		}
	case st.LoadedFrom == "":
		c.Detail = path + " is installed, but " + manager + " has not loaded it, so cilockd does not start from it"
		c.Hint = "`" + cilockd.InstallCommand + "` loads it again"
	case st.Disabled:
		c.Detail = path + " is installed and " + manager + " loads it, but it is disabled (" + st.DisabledHow + "), so cilockd does not start at the next login"
		c.Hint = "`" + st.Enable + "` starts it at every login again"
	default:
		c.Status = doctorPass
		c.Detail = path + " is installed, " + manager + " loads cilockd from it and starts it at login (" + checkNameDaemonReachable + " reports whether it answers)"
	}
	return c
}

// portState is what the daemon-reachable probe learned about the port.
type portState int

const (
	// portUnknown: the probe could not read the answer (timeout,
	// cancellation, or an error other than a refused connect).
	portUnknown portState = iota
	// portRefused: the kernel refused the connect; nothing listens.
	portRefused
	// portAnswered: something answered HTTP on the port.
	portAnswered
)

// portHolderCommand is the OS's own command that names the process listening
// on addr's port, so a daemon-reachable hint is something to run rather than
// prose (AG-7, cilock-d-ux.md F7).
func portHolderCommand(goos, addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		port = addr
	}
	switch goos {
	case "darwin":
		return "lsof -nP -iTCP:" + port + " -sTCP:LISTEN"
	case "windows":
		return "netstat -ano -p tcp | findstr :" + port
	default:
		return "ss -ltnp 'sport = :" + port + "'"
	}
}

// probeDaemonOwnerFirst is probeDaemon with the owner-only socket asked first,
// where addr is cilockd's own address: cilockd serves that socket unless it was
// asked for loopback TCP, so a user's daemon is reachable there and nowhere on
// the port. A socket that is not there, or that nothing accepts on, falls back
// to the port.
func probeDaemonOwnerFirst(ctx context.Context, addr string) (DoctorCheck, portState) {
	if addr != cilockd.ListenAddr {
		return probeDaemon(ctx, addr)
	}
	return ownerThenPort(ctx, addr)
}

// ownerThenPort is the owner-only socket's row, or addr's when there is no
// socket to ask. A cilockd that answers only on addr passes with a note that
// `cilock mcp` will not reach it (#25388).
func ownerThenPort(ctx context.Context, addr string) (DoctorCheck, portState) {
	ch, err := cilockd.DefaultOwnerChannel(os.Getenv, os.Geteuid())
	if err != nil {
		return probeDaemon(ctx, addr)
	}
	return channelThenPort(ctx, ch, addr)
}

// channelThenPort is ownerThenPort for one channel. A stopped service with
// nothing on the port keeps the stopped detail and its start hint, as `daemon
// status` does (stoppedOrLoopback, #25520).
func channelThenPort(ctx context.Context, ch cilockd.OwnerChannel, addr string) (DoctorCheck, portState) {
	st, found := ch.Probe(ctx)
	if c, port, ok := ownerChannelCheck(ch, st, found); ok {
		return c, port
	}
	c, port := probeDaemon(ctx, addr)
	switch {
	case c.Status == doctorPass && ch.Noun == cilockd.NounSocket:
		c.Detail += "; " + loopbackOnlyNote(ch.Where)
		c.Hint = "for an agent's `cilock mcp`, run `cilock -d` as this user; keep the loopback daemon only if it was started with `--listen` or `CILOCKD_LISTEN` on purpose"
	case port == portRefused && found && st.Kind == cilockd.DownStopped:
		c.Status = doctorWarn
		c.Detail = "the owner-only " + ch.Noun + " " + st.URL + " is not usable: " + st.Detail + ", and nothing answers " + addr
		c.Hint = ch.HintFor(st.Kind)
	case port == portRefused:
		if d := serviceAbsenceDetail(ctx, ch, addr); d != "" {
			c.Detail = d
		}
	}
	return c, port
}

// serviceAbsenceDetail is what the row says when the port refused and the
// channel is a pipe. "No cilockd runs here" is said only when the service is
// confirmed absent (the pipe probe finds no door); a service that could not be
// queried, or whose state could not be read, may be running and serving only its
// pipe, so the row says it does not know.
func serviceAbsenceDetail(ctx context.Context, ch cilockd.OwnerChannel, addr string) string {
	why := pipeAbsence(ch)
	if why == "" {
		return ""
	}
	if _, found := ch.Probe(ctx); !found {
		return why + ", and nothing answers " + addr + "; no cilockd runs here, and `cilock run` signs in-process as it does without one"
	}
	return "the cilockd service state could not be read (" + why + "), and nothing answers " + addr + "; a service that serves only its pipe would look the same"
}

// ownerChannelCheck is the owner channel's answer (st, found) as a doctor row;
// ok is false when there is no door to ask.
func ownerChannelCheck(ch cilockd.OwnerChannel, st cilockd.ListenerState, found bool) (DoctorCheck, portState, bool) {
	// A stopped service says nothing about a console-run cilockd on loopback:
	// ask the port, as for no service; channelThenPort keeps the stopped
	// detail if nothing answers.
	if !found || st.Kind == cilockd.DownStopped {
		return DoctorCheck{}, portUnknown, false
	}
	c := DoctorCheck{Name: checkNameDaemonReachable}
	if st.Status == doctorPass {
		c.Status = doctorPass
		c.Detail = "cilockd answers on its owner-only " + ch.Noun + " " + st.URL + " (" + ch.Checked + ")"
		return c, portAnswered, true
	}
	c.Status = doctorWarn
	c.Detail = "the owner-only " + ch.Noun + " " + st.URL + " is not usable: " + st.Detail
	c.Hint = ch.HintFor(st.Kind)
	return c, portUnknown, true
}

// probeDaemon reports what holds addr. Refused is the only answer read as
// "nothing there"; a timeout, a cancelled context, or any other error is
// "could not read", which warns and never claims the port is free.
func probeDaemon(ctx context.Context, addr string) (DoctorCheck, portState) {
	c := DoctorCheck{Name: checkNameDaemonReachable}
	url := "http://" + addr + "/"
	ctx, cancel := context.WithTimeout(ctx, daemonProbeTimeout)
	defer cancel()
	client := &http.Client{
		// No proxy: HTTP_PROXY must not route a loopback probe off the box.
		Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{}).DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		c.Status, c.Detail = doctorWarn, "could not probe "+addr+": "+err.Error()
		return c, portUnknown
	}
	req.Header.Set(cilockd.ProtocolHeader, strconv.Itoa(cilockd.ProtocolVersion))
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() == nil && isConnRefused(err) {
			c.Status = doctorSkip
			c.Detail = "nothing answers " + url + "; no cilockd runs here, and `cilock run` signs in-process as it does without one"
			return c, portRefused
		}
		c.Status = doctorWarn
		c.Detail = "could not read whether cilockd answers " + url + ": " + err.Error()
		c.Hint = "run `cilock doctor` again; if it repeats, something holds the port without answering: `" + portHolderCommand(runtime.GOOS, addr) + "` shows what"
		return c, portUnknown
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get(cilockd.ProtocolHeader); got != strconv.Itoa(cilockd.ProtocolVersion) {
		c.Status = doctorWarn
		c.Detail = "something answers " + url + " but it is not cilockd (" + cilockd.ProtocolHeader + ": " + strconv.Quote(got) + "); a daemon installed later cannot bind this port"
		c.Hint = "find the process holding " + addr + " with `" + portHolderCommand(runtime.GOOS, addr) + "` and stop it before installing cilockd"
		return c, portAnswered
	}
	c.Status = doctorPass
	c.Detail = "cilockd answers " + url + " (Declared: this cilock does not check which uid holds the port)"
	return c, portAnswered
}
