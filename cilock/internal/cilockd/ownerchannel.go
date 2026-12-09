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
	"net"
	"net/http"
	"os"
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
	// not there (and what to show), rather than that what is there is refused.
	Check      func() error
	NotRunning func(error) (string, bool)
	// Dial is the verified connection; nothing is written before it returns.
	Dial func(context.Context) (net.Conn, error)
	// Probe asks whether cilockd answers; false means there is no door at all,
	// so the caller may look at the loopback port.
	Probe func(context.Context) (ListenerState, bool)

	// Instructions is the degraded server's action list for this OS, and
	// StartHint finishes the sentence "if it is not running, ..." in an error.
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
	downKindUnknown  = ""
)

// ErrNotTheService is a pipe whose server is not the running cilockd service.
var ErrNotTheService = errors.New("the pipe is not served by the cilockd service")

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
	return OwnerChannel{
		Where: s.Path, Noun: NounSocket,
		Check: func() error { return s.Verify(uid) },
		NotRunning: func(err error) (string, bool) {
			if errors.Is(err, os.ErrNotExist) {
				return "no socket at " + s.Path, true
			}
			return "", false
		},
		Dial: func(ctx context.Context) (net.Conn, error) {
			if err := s.Verify(uid); err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, "unix", s.Path)
		},
		Probe:        func(ctx context.Context) (ListenerState, bool) { return ProbeOwnerSocket(ctx, s, uid) },
		Instructions: DownInstructions,
		StartHint:    "start it with `" + StartCommand + "`",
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
		// Account-specific guidance needs an access refusal or a server that is
		// not the service; a reset or a protocol mismatch proves neither.
		st.Status, st.State, st.Detail, st.Kind = statusFail, "refused", socketReason(errors.Unwrap(err)), DownUnresponsive
		if errors.Is(err, os.ErrPermission) || errors.Is(err, ErrNotTheService) {
			st.Kind = DownPipeRefused
		}
		return st
	}
	_ = resp.Body.Close()
	if resp.Header.Get(ProtocolHeader) != strconv.Itoa(ProtocolVersion) {
		st.Status, st.State, st.Detail, st.Kind = statusFail, stateNotCilockd, "something answers "+st.URL+" without "+ProtocolHeader+": 1; it is not cilockd", DownPipeRefused
		return st
	}
	st.Status, st.State = statusPass, stateListening
	return st
}
