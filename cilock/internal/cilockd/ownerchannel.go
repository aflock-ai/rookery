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
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"time"
)

// OwnerChannel is cilockd's owner-only door as `cilock mcp`, `cilock doctor`
// and `cilock daemon status` reach it: a Unix socket on Linux and macOS, the
// named pipe of the Windows service on Windows. Every dial through it checks
// who serves the far end first and sends nothing to a server that fails the
// check; none of it ever falls back to loopback TCP.
type OwnerChannel struct {
	// Where is the socket path or pipe name, as shown to the user.
	Where string
	// Noun is NounSocket or NounPipe.
	Noun string
	// Check refuses before any token is fetched, with a reason a person can
	// read. NotRunning says whether such an error means cilockd is simply
	// not there, what to show, and what to do about it for that error; false
	// means what is there (or what could not be read) is refused.
	Check      func() error
	NotRunning func(error) (detail, hint string, ok bool)
	// Dial is the verified connection; nothing is written before it returns.
	Dial func(context.Context) (net.Conn, error)
	// Probe asks whether cilockd answers; false means there is no door at all,
	// so the caller may look at the loopback port.
	Probe func(context.Context) (ListenerState, bool)

	// Instructions is the degraded server's action list for this OS, and
	// StartHint finishes the sentence "if it is not running, ..." after a dial
	// that failed while Check still passed.
	Instructions string
	// Guide, when set, is Instructions and StartCommand for one reason cilockd
	// is out of reach (a Down* constant); a shared machine's second user must
	// not be told to install what is installed for someone else.
	Guide func(kind string) (instructions, startCommand string)
	// AbsentKind is the kind of a probe that finds no door at all: the Windows
	// pipe's absence means the service is not installed; a Unix socket's
	// absence says nothing about installation, so it has no kind.
	AbsentKind string
	StartHint  string
	// StartCommand and CheckCommand are what cilockd_status reports.
	StartCommand string
	CheckCommand string
	// Checked is what a passing doctor row says was verified; FixHint is what
	// its warning says to do.
	Checked string
	FixHint string
	// FixHintFor, when set, is the hint for one probe kind (a Down* constant),
	// so a timeout is not answered with advice about another account.
	FixHintFor func(kind string) string
}

// What an owner channel is, as its error text names it.
const (
	NounSocket = "socket"
	NounPipe   = "pipe"
)

// Why cilockd is out of reach, as far as the channel can tell.
const (
	DownNotInstalled = "not-installed"
	DownStopped      = "stopped"
	DownOtherAccount = "other-account"
	DownPipeRefused  = "pipe-refused"
	// DownUnresponsive is a running service whose pipe did not answer in time:
	// no evidence it belongs to another account.
	DownUnresponsive = "unresponsive"
	// DownTransitioning is a service the SCM reports starting, stopping,
	// pausing or resuming: its pipe is not asked, and nothing is said to time out.
	DownTransitioning = "transitioning"
	// DownPaused is a service the SCM reports paused: it stays paused until an
	// administrator resumes it, so waiting is not the step.
	DownPaused = "paused"
	// DownRestarted is a service whose process changed between the verified
	// dial's two SCM reads, with the pipe served by one of them: a restart, so
	// nothing was sent and a retry is the step.
	DownRestarted = "restarted"
	// DownSCMUnreadable is a service whose state the service control manager
	// did not give this cilock: never read as not installed or stopped.
	DownSCMUnreadable = "scm-unreadable"
	// DownProtocolMismatch is the service itself, on its own verified pipe,
	// speaking another protocol version than this cilock.
	DownProtocolMismatch = "protocol-mismatch"
	// DownServiceError is the service, on its own verified pipe, failing the
	// request with an HTTP 5xx and no protocol header: an error, not a version.
	DownServiceError = "service-error"
	// DownNotTheService is a pipe whose server is not the running service.
	DownNotTheService = "not-the-service"
	downKindUnknown   = ""
)

// ErrNotTheService is a pipe whose server is not the running cilockd service.
var ErrNotTheService = errors.New("the pipe is not served by the cilockd service")

// ErrServiceRestarted is a pipe served by the cilockd service's process before
// or after a restart that happened while this cilock connected.
var ErrServiceRestarted = errors.New("the cilockd service restarted while this cilock connected")

// downErr is a probe failure that knows its Down* kind.
type downErr struct {
	kind string
	err  error
}

func (e *downErr) Error() string { return e.err.Error() }
func (e *downErr) Unwrap() error { return e.err }

func downKindOf(err error) string {
	var d *downErr
	if errors.As(err, &d) {
		return d.kind
	}
	return downKindUnknown
}

// HintFor is the doctor hint for a failed probe of this kind.
func (c OwnerChannel) HintFor(kind string) string {
	if c.FixHintFor != nil {
		if h := c.FixHintFor(kind); h != "" {
			return h
		}
	}
	return c.FixHint
}

// unreachable is what the relay answers when Check refuses before anything is
// sent: cilockd is not running, with the step for why, or what is there is
// refused and gets nothing.
func (c OwnerChannel) unreachable(err error) string {
	if detail, hint, ok := c.NotRunning(err); ok {
		return "cilockd is not running (" + detail + "); " + hint
	}
	return "refusing the " + c.Noun + " at " + c.Where + " and sending nothing to it: " + err.Error()
}

// stateNow is what a Check refusal says about the door after a request that
// may already have reached cilockd: the state now, with no claim about what
// was sent.
func (c OwnerChannel) stateNow(err error) string {
	if detail, hint, ok := c.NotRunning(err); ok {
		return "cilockd is not running now (" + detail + "); " + hint
	}
	return "the " + c.Noun + " at " + c.Where + " is refused now: " + err.Error()
}

// guide is the instructions and start command for a down kind on this channel.
func (c OwnerChannel) guide(kind string) (string, string) {
	if c.Guide != nil {
		return c.Guide(kind)
	}
	return c.Instructions, c.StartCommand
}

// SocketChannel is the owner's Unix socket as a channel: the path is verified
// (owner, 0700 directory, 0600 socket, no link) before every dial.
func SocketChannel(s OwnerSocket, uid int) OwnerChannel {
	return socketChannel(s, uid, runtime.GOOS)
}

// socketChannel is SocketChannel with its hints for goos.
func socketChannel(s OwnerSocket, uid int, goos string) OwnerChannel {
	startHint := socketStartHint(goos)
	return OwnerChannel{
		Where: s.Path, Noun: NounSocket,
		Check: func() error { return s.Verify(uid) },
		NotRunning: func(err error) (string, string, bool) {
			if errors.Is(err, os.ErrNotExist) {
				return "no socket at " + s.Path, startHint, true
			}
			return "", "", false
		},
		Dial: func(ctx context.Context) (net.Conn, error) {
			if err := s.Verify(uid); err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, "unix", s.Path)
		},
		Probe:        func(ctx context.Context) (ListenerState, bool) { return ProbeOwnerSocket(ctx, s, uid) },
		Instructions: DownInstructions,
		StartHint:    startHint,
		StartCommand: StartCommand,
		CheckCommand: CheckCommand,
		Checked:      "checked: owner, a 0700 directory, a 0600 socket, no symlink",
		FixHint:      "stop cilockd, remove what is at that path only if it is yours, and start `cilock -d` again",
	}
}

// probeOwnerOverConn asks whether cilockd answers on a verified connection: GET
// / with the protocol header, and the same header back. A dial that fails here
// is a refusal of what is there (the service is running, so the door exists),
// never "no daemon".
func probeOwnerOverConn(ctx context.Context, st ListenerState, dial func(context.Context) (net.Conn, error)) ListenerState {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ListenAddr+"/", nil)
	if err != nil {
		st.Status, st.State, st.Detail = statusFail, stateNotListening, err.Error()
		return st
	}
	req.Header.Set(ProtocolHeader, strconv.Itoa(ProtocolVersion))
	resp, err := client.Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			st.Status, st.State, st.Detail, st.Kind = statusFail, stateNotListening, "nothing answers "+st.URL, DownUnresponsive
			return st
		}
		// Account-specific guidance needs an access refusal; a reset proves
		// nothing, and a server that is not the service is not an account.
		st.Status, st.State, st.Detail, st.Kind = statusFail, stateRefused, socketReason(errors.Unwrap(err)), DownUnresponsive
		// The verified dial asks the SCM again; a state it read there (a
		// service that stopped since the first query) is kept as read.
		switch {
		case errors.Is(err, ErrNotTheService):
			st.Kind = DownNotTheService
		case errors.Is(err, ErrServiceRestarted):
			st.State, st.Kind = stateNotListening, DownRestarted
		case isServiceState(err):
			st.State, st.Kind = stateNotListening, serviceDownKind(err)
			switch st.Kind {
			case DownOtherAccount:
				st.State = stateRefused
			case DownSCMUnreadable:
				st.State = stateUnreadable
			}
		case errors.Is(err, os.ErrPermission):
			st.Kind = DownPipeRefused
		}
		return st
	}
	_ = resp.Body.Close()
	got := resp.Header.Get(ProtocolHeader)
	// A server error that names no version, or this cilock's own, is the
	// service failing, not a version skew and never a pass: reinstalling
	// would not mend it (#25520, #25583).
	if resp.StatusCode >= http.StatusInternalServerError {
		switch got {
		case "":
			return serviceErrorState(st, resp.StatusCode, "no "+ProtocolHeader+" header")
		case strconv.Itoa(ProtocolVersion):
			return serviceErrorState(st, resp.StatusCode, ProtocolHeader+" "+got)
		}
	}
	// The dial verified who serves this door, so another protocol here is the
	// service at another version, not someone else's server (#25477).
	if got != strconv.Itoa(ProtocolVersion) {
		st.Status, st.State, st.Kind = statusFail, stateWrongProtocol, DownProtocolMismatch
		st.Detail = fmt.Sprintf("cilockd answers %s with %s %q, and this cilock speaks %d: the two are different versions", st.URL, ProtocolHeader, got, ProtocolVersion)
		return st
	}
	st.Status, st.State = statusPass, stateListening
	return st
}
