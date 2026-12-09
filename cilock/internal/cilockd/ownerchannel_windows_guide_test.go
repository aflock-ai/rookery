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
		NotRunning: func(err error) (string, bool) { return err.Error(), true },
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
	}
	for _, c := range cases {
		ch := &OwnerChannel{Where: OwnerPipeName, Noun: "pipe", Check: func() error { return nil },
			NotRunning: func(err error) (string, bool) { return err.Error(), true },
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
		NotRunning: func(err error) (string, bool) { return err.Error(), true },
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
		NotRunning: func(err error) (string, bool) { return err.Error(), true },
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
	kinds := []string{"", DownNotInstalled, DownStopped, DownOtherAccount, DownPipeRefused, DownUnresponsive}
	for _, k := range kinds {
		ins, start := windowsGuide(k)
		if ins == "" {
			t.Errorf("%q: no instructions", k)
		}
		installs := strings.Contains(ins, WindowsInstallCommand)
		if want := k == "" || k == DownNotInstalled; installs != want {
			t.Errorf("%q: install command present=%v, want %v", k, installs, want)
		}
		starts := strings.Contains(ins, WindowsStartCommand)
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
