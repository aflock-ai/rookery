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

//go:build linux || darwin

// jade:ring local

package cilockd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// With cilockd down on a channel, the handshake still completes and the agent
// is given this OS's steps: the one-time install, why it asks for an
// administrator prompt, and the pipe it will answer on.
func TestDownServerOnAWindowsChannelNamesTheInstallAndWhy(t *testing.T) {
	ch := &OwnerChannel{
		Where: OwnerPipeName, Noun: "pipe",
		Check:      func() error { return errors.New("the cilockd service is not installed or cannot be queried") },
		NotRunning: func(err error) (string, string, bool) { return err.Error(), "", true },
		Dial:       func(context.Context) (net.Conn, error) { return nil, errors.New("must not dial") },
		Probe:      func(context.Context) (ListenerState, bool) { return ListenerState{}, false },
		// The relay must take everything OS-specific from the channel.
		Instructions: WindowsDownInstructions, StartCommand: WindowsInstallCommand, CheckCommand: WindowsCheckCommand,
	}
	r := &StdioRelay{Platform: testPlatform, Channel: ch, Version: "v-test", Log: io.Discard, Bearer: tokenOf(agentToken, nil)}
	got := speak(t, r, initLine, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, callArgs(3, DownTool, map[string]any{}))
	ins, _ := result(t, answer(t, got, float64(1)))["instructions"].(string)
	if ins != WindowsDownInstructions {
		t.Fatalf("instructions %q", ins)
	}
	for _, must := range []string{
		"cilockd is not running", WindowsInstallCommand, "one administrator prompt", "only the user can approve it",
		`NT SERVICE\cilockd`, OwnerPipeName, "opens no network port", WindowsStartCommand, WindowsUninstallCommand, WindowsCheckCommand,
		"access is denied", DownTool,
	} {
		if !strings.Contains(ins, must) {
			t.Errorf("the Windows instructions lack %q", must)
		}
	}
	for _, mustNot := range []string{"cilock -d", "not root", "CILOCKD_LISTEN", "WSL"} {
		if strings.Contains(ins, mustNot) {
			t.Errorf("the Windows instructions carry the Unix step %q", mustNot)
		}
	}
	call := result(t, answer(t, got, float64(3)))
	sc := call["structuredContent"].(map[string]any)
	text := call["content"].([]any)[0].(map[string]any)["text"].(string)
	if sc["socket"] != OwnerPipeName || sc["start_command"] != WindowsInstallCommand || sc["check_command"] != WindowsCheckCommand ||
		sc["running_now"] != false || !strings.Contains(text, "Tried: "+OwnerPipeName) || !strings.Contains(text, "not installed") {
		t.Fatalf("cilockd_status %v", call)
	}
}

// Why cilockd is out of reach decides what the agent is told: install only
// when nothing is installed, start when it is stopped, and for a service that
// belongs to another account never install (a shared machine would get a
// second service), and the status tool carries the state.
func TestDownServerGuidesByWhyCilockdIsOutOfReach(t *testing.T) {
	cases := []struct {
		kind      string
		must      []string
		mustNot   []string
		startIs   string
		wantInstr string
	}{
		{DownNotInstalled, []string{"cilock daemon install", "administrator prompt"}, nil, WindowsInstallCommand, WindowsDownInstructions},
		{DownStopped, []string{WindowsStartCommand, "installed but not running"}, []string{"daemon install"}, WindowsStartCommand, WindowsStoppedInstructions},
		{DownOtherAccount, []string{"belongs to another Windows account", "Do not install"}, []string{"cilock daemon install", WindowsStartCommand}, "", WindowsOtherAccountInstructions},
		{DownPipeRefused, []string{"belongs to another Windows account", "Do not install"}, []string{"cilock daemon install"}, "", WindowsOtherAccountInstructions},
		{DownUnresponsive, []string{"did not answer in time", "Do not install"}, []string{"belongs to another", "cilock daemon install"}, WindowsCheckCommand, WindowsUnresponsiveInstructions},
		{DownTransitioning, []string{"starting, stopping, pausing or resuming", "Do not install"}, []string{"did not answer in time", "cilock daemon install", "net stop", "paused"}, WindowsCheckCommand, WindowsTransitioningInstructions},
		{DownPaused, []string{"paused", WindowsContinueCommand, "stays paused"}, []string{"few seconds", "cilock daemon install", WindowsStartCommand}, WindowsContinueCommand, WindowsPausedInstructions},
		{DownRestarted, []string{"restarted", "sent nothing", "Do not install"}, []string{"belongs to another", "cilock daemon install", WindowsStartCommand}, WindowsCheckCommand, WindowsRestartedInstructions},
		{DownServiceError, []string{"server error", "Do not install"}, []string{"belongs to another", "cilock daemon install", "protocol version"}, WindowsCheckCommand, WindowsServiceErrorInstructions},
		{DownSCMUnreadable, []string{"could not read", "Do not install"}, []string{"belongs to another", "cilock daemon install", WindowsStartCommand}, WindowsCheckCommand, WindowsUnreadableInstructions},
		{DownProtocolMismatch, []string{"protocol", "same cilock release"}, []string{"belongs to another", WindowsStartCommand}, WindowsCheckCommand, WindowsProtocolInstructions},
		{DownNotTheService, []string{"not the running cilockd service", "Do not install"}, []string{"belongs to another", "cilock daemon install", WindowsStartCommand}, WindowsCheckCommand, WindowsNotTheServiceInstructions},
	}
	for _, c := range cases {
		ch := &OwnerChannel{Where: OwnerPipeName, Noun: "pipe", Check: func() error { return nil },
			NotRunning: func(err error) (string, string, bool) { return err.Error(), "", true },
			Dial:       func(context.Context) (net.Conn, error) { return nil, errors.New("must not dial") },
			Probe: func(context.Context) (ListenerState, bool) {
				return ListenerState{Status: statusFail, State: "refused", Detail: "why " + c.kind, Kind: c.kind}, true
			},
			Instructions: WindowsDownInstructions, Guide: windowsGuide}
		r := &StdioRelay{Platform: testPlatform, Channel: ch, Log: io.Discard}
		got := speak(t, r, initLine, callArgs(3, DownTool, map[string]any{}))
		ins, _ := result(t, answer(t, got, float64(1)))["instructions"].(string)
		if ins != c.wantInstr {
			t.Errorf("%s: wrong instructions %q", c.kind, ins)
		}
		for _, m := range c.must {
			if !strings.Contains(ins, m) {
				t.Errorf("%s: instructions lack %q", c.kind, m)
			}
		}
		for _, m := range c.mustNot {
			if strings.Contains(ins, m) {
				t.Errorf("%s: instructions carry %q", c.kind, m)
			}
		}
		sc := result(t, answer(t, got, float64(3)))["structuredContent"].(map[string]any)
		if sc["state"] != c.kind || sc["start_command"] != c.startIs {
			t.Errorf("%s: status state %v start %v", c.kind, sc["state"], sc["start_command"])
		}
	}
}

// Once cilockd answers, cilockd_status says so without repeating the steps for
// when it was down: no start command, and a reconnect instruction.
func TestDownServerStatusAfterRecoveryDropsTheStartSteps(t *testing.T) {
	var up atomic.Bool
	ch := &OwnerChannel{Where: OwnerPipeName, Noun: "pipe", Check: func() error { return nil },
		NotRunning: func(err error) (string, string, bool) { return err.Error(), "", true },
		Dial:       func(context.Context) (net.Conn, error) { return nil, errors.New("not used") },
		Probe: func(context.Context) (ListenerState, bool) {
			if up.Load() {
				return ListenerState{Status: statusPass, State: "listening"}, true
			}
			return ListenerState{Status: statusFail, State: "not-listening", Detail: "stopped", Kind: DownStopped}, true
		},
		Instructions: WindowsDownInstructions, Guide: windowsGuide}
	r := &StdioRelay{Platform: testPlatform, Channel: ch, Log: io.Discard}
	r.down = r.probe()
	up.Store(true)
	var out strings.Builder
	r.serveDownCall(&out, relayRequest{ID: []byte("3")}, []byte(`{"params":{"name":"`+DownTool+`"}}`))
	var m map[string]any
	if err := json.Unmarshal([]byte(out.String()), &m); err != nil {
		t.Fatal(err)
	}
	res := m["result"].(map[string]any)
	sc := res["structuredContent"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if sc["running_now"] != true || sc["state"] != "running" || sc["start_command"] != "" {
		t.Errorf("status after recovery: %v", sc)
	}
	if !strings.Contains(text, "reconnect") || strings.Contains(text, WindowsInstallCommand) || strings.Contains(text, WindowsStartCommand) {
		t.Errorf("text after recovery repeats the old steps: %q", text)
	}
}

// The steps in a status call follow the state now. A session that began with
// nothing installed and finds another account's service gets the other-account
// text and no start command, never the uninstall-and-reinstall advice.
func TestDownServerStatusFollowsTheStateNow(t *testing.T) {
	var kind atomic.Value
	kind.Store(DownNotInstalled)
	ch := &OwnerChannel{Where: OwnerPipeName, Noun: "pipe", Check: func() error { return nil },
		NotRunning: func(err error) (string, string, bool) { return err.Error(), "", true },
		Dial:       func(context.Context) (net.Conn, error) { return nil, errors.New("not used") },
		Probe: func(context.Context) (ListenerState, bool) {
			return ListenerState{Status: statusFail, State: "refused", Detail: "now " + kind.Load().(string), Kind: kind.Load().(string)}, true
		},
		Instructions: WindowsDownInstructions, Guide: windowsGuide}
	r := &StdioRelay{Platform: testPlatform, Channel: ch, Log: io.Discard}
	r.down = r.probe()
	if r.downInstructions() != WindowsDownInstructions {
		t.Fatal("setup: the session should start as not installed")
	}
	kind.Store(DownOtherAccount)
	var out strings.Builder
	r.serveDownCall(&out, relayRequest{ID: []byte("3")}, []byte(`{"params":{"name":"`+DownTool+`"}}`))
	var m map[string]any
	if err := json.Unmarshal([]byte(out.String()), &m); err != nil {
		t.Fatal(err)
	}
	res := m["result"].(map[string]any)
	sc := res["structuredContent"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if sc["state"] != DownOtherAccount || sc["start_command"] != "" {
		t.Errorf("status: %v", sc)
	}
	if !strings.Contains(text, "belongs to another Windows account") || strings.Contains(text, WindowsInstallCommand) || strings.Contains(text, WindowsUninstallCommand) {
		t.Errorf("the text follows the start state, not the state now: %q", text)
	}
}

// For every kind the guide is consistent: it says to install only when nothing
// is installed (or it is unknown), to start only when stopped, and never sends
// a user whose service is another account's to install, uninstall or start it.
func TestWindowsGuideForEveryKind(t *testing.T) {
	kinds := []string{"", DownNotInstalled, DownStopped, DownOtherAccount, DownPipeRefused, DownUnresponsive,
		DownTransitioning, DownPaused, DownRestarted, DownServiceError, DownSCMUnreadable, DownProtocolMismatch, DownNotTheService}
	for _, k := range kinds {
		ins, start := windowsGuide(k)
		if ins == "" {
			t.Errorf("%q: no instructions", k)
		}
		installs := strings.Contains(ins, WindowsInstallCommand)
		// A version skew is mended by reinstalling from this cilock.
		if want := k == "" || k == DownNotInstalled || k == DownProtocolMismatch; installs != want {
			t.Errorf("%q: install command present=%v, want %v", k, installs, want)
		}
		starts := strings.Contains(ins, WindowsStartCommand)
		// Only an access refusal is evidence of another account (#25477).
		other := strings.Contains(ins, "belongs to another Windows account")
		if want := k == DownOtherAccount || k == DownPipeRefused; other != want {
			t.Errorf("%q: other-account text present=%v, want %v", k, other, want)
		}
		// The states this cilock cannot tie to a stopped service: nothing to start.
		unknown := k == DownTransitioning || k == DownPaused || k == DownRestarted || k == DownSCMUnreadable || k == DownProtocolMismatch || k == DownNotTheService
		if unknown && (starts || start == WindowsStartCommand) {
			t.Errorf("%q: a start step for a service not known to be stopped: %q / %q", k, ins, start)
		}
		if k == DownOtherAccount || k == DownPipeRefused {
			if starts || strings.Contains(ins, WindowsUninstallCommand) || start != "" {
				t.Errorf("%q: sends another account's user to start or uninstall: %q / %q", k, ins, start)
			}
		}
		if k == DownStopped && (!starts || start != WindowsStartCommand) {
			t.Errorf("stopped: no start step: %q / %q", ins, start)
		}
	}
}

// A request that failed in transport may have reached cilockd, so when the
// state read after it shows the service gone, the answer keeps the transport
// error and the state now, and never claims nothing was sent.
func TestRelayAfterAFailedRequestNamesTheStateNowAndClaimsNothingUnsent(t *testing.T) {
	for _, c := range []struct {
		err  error
		must string
	}{
		{errServiceStopped, WindowsStartCommand},
		{errors.New("OpenSCManager: The RPC server is unavailable."), "RPC server"},
	} {
		ch, _ := channelWith(t, cilockdLike(nil))
		var checks atomic.Int32
		ch.Check = func() error {
			if checks.Add(1) > 1 {
				return c.err
			}
			return nil
		}
		ch.NotRunning = pipeNotRunning
		ch.Dial = func(context.Context) (net.Conn, error) { return nil, errors.New("connection reset by peer") }
		r := &StdioRelay{Platform: testPlatform, Channel: ch, Bearer: tokenOf(agentToken, nil), Log: io.Discard}
		got := speak(t, r, initLine)
		e, _ := answer(t, got, float64(1))["error"].(map[string]any)
		msg, _ := e["message"].(string)
		if !strings.Contains(msg, "did not answer") || !strings.Contains(msg, "reset") || !strings.Contains(msg, c.must) || strings.Contains(msg, "sending nothing") {
			t.Errorf("%v: %q", c.err, msg)
		}
	}
}

// A state the verified dial read from the SCM (the service stopped between
// the first query and the dial's own, or the SCM failed to answer the second)
// is kept as read, not called a timeout; a restart between the two reads is
// a restart, not another process (#25520).
func TestProbeOwnerOverConnKeepsTheStateTheDialRead(t *testing.T) {
	st := ListenerState{URL: "pipe:x"}
	// The second read's failure, wrapped as dialVerified and serviceProcessID wrap it.
	again := func(err error) error {
		return fmt.Errorf("the cilockd service could not be read again after connecting to x: refusing to send anything: %w", err)
	}
	for _, c := range []struct {
		err         error
		kind, state string
	}{
		{errServiceStopped, DownStopped, stateNotListening},
		{fmt.Errorf("%w (state 3)", errServiceBetween), DownTransitioning, stateNotListening},
		{errServicePaused, DownPaused, stateNotListening},
		{fmt.Errorf("x: %w", errServiceAbsent), DownNotInstalled, stateNotListening},
		{again(fmt.Errorf("%w: could not read the cilockd service's state: %w", errSCMUnreadable, errors.New("The RPC server is unavailable."))), DownSCMUnreadable, stateUnreadable},
		{again(fmt.Errorf("%w: could not open the service control manager: %w", errSCMUnreadable, errors.New("Access is denied."))), DownSCMUnreadable, stateUnreadable},
		{pipeServerErr("x", 20, 10, 20), DownRestarted, stateNotListening},
	} {
		dial := func(context.Context) (net.Conn, error) { return nil, c.err }
		if got := probeOwnerOverConn(t.Context(), st, dial); got.Kind != c.kind || got.State != c.state || got.Status != statusFail {
			t.Errorf("%v: %+v", c.err, got)
		}
	}
}

// A service that stops after the handshake is reported as what it is when the
// request is made: a stopped service is started, never installed; one that is
// not installed is installed; and an SCM this cilock could not read, or a
// service this account may not query, is a refusal that tells no one to
// install (#25477). The agent's token never leaves the relay in those cases.
func TestRelayNamesTheServiceStateAfterTheHandshake(t *testing.T) {
	cases := []struct {
		name          string
		err           error
		must, mustNot []string
	}{
		{"stopped", errServiceStopped, []string{"installed and stopped", WindowsStartCommand}, []string{"daemon install"}},
		{"not installed", fmt.Errorf("open: %w", errServiceAbsent), []string{"not installed", WindowsInstallCommand}, []string{WindowsStartCommand}},
		{"starting", fmt.Errorf("%w (state 2)", errServiceBetween), []string{"try again", "starting"}, []string{"daemon install", WindowsStartCommand}},
		{"scm unreadable", errors.New("OpenSCManager: The RPC server is unavailable."), []string{"refusing the pipe", "RPC server"}, []string{"daemon install", WindowsStartCommand}},
		{"denied", fmt.Errorf("open: %w", errServiceDenied), []string{"refusing the pipe", "may not query"}, []string{"daemon install", WindowsStartCommand}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var tok atomic.Value
			ch, _ := channelWith(t, cilockdLike(&tok))
			// The probe at start found cilockd answering (channelWith), so
			// the session is up; then the service went, before any request.
			ch.Check = func() error { return c.err }
			ch.NotRunning = pipeNotRunning
			r := &StdioRelay{Platform: testPlatform, Channel: ch, Bearer: tokenOf(agentToken, nil), Log: io.Discard}
			got := speak(t, r, initLine, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			e, _ := answer(t, got, float64(2))["error"].(map[string]any)
			if e == nil {
				t.Fatalf("tools/list after the service went answered %v", got)
			}
			msg, _ := e["message"].(string)
			for _, m := range c.must {
				if !strings.Contains(msg, m) {
					t.Errorf("%q lacks %q", msg, m)
				}
			}
			for _, m := range c.mustNot {
				if strings.Contains(msg, m) {
					t.Errorf("%q carries %q", msg, m)
				}
			}
			if tok.Load() != nil {
				t.Errorf("the token reached the daemon: %v", tok.Load())
			}
		})
	}
}
