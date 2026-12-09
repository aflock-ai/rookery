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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const (
	winPlatform = "https://platform.example"
	winToken    = "agent-token-for-the-squatter-test"
	winInit     = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
)

// winSpeak runs the relay over lines and returns its answers by request id.
func winSpeak(t *testing.T, r *StdioRelay, lines ...string) map[float64]map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := r.Run(t.Context(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	got := map[float64]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("the relay wrote a line that is not JSON: %q", l)
		}
		got[m["id"].(float64)] = m
	}
	return got
}

func winResult(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", m)
	}
	return r
}

// squatter holds a pipe name the way a local process racing the service would,
// and counts the connections made to it and the bytes read from them.
func squatter(t *testing.T) (name string, conns, bytesIn *atomic.Int64) {
	t.Helper()
	name = testPipeName(t)
	ln := listenOrFatal(t, name, "D:P(A;;GA;;;"+mustSID(t)+")")
	conns, bytesIn = new(atomic.Int64), new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				var b [4096]byte
				for {
					n, err := c.Read(b[:])
					bytesIn.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return name, conns, bytesIn
}

// The relay over a real pipe whose server is not the process the service
// control manager reports: the agent's token and every request byte stay with
// the relay, in both ways it can meet the squatter. At start the probe sees it
// and the session is the degraded server; if the door is swapped after the
// probe passed, the request is refused at the dial.
func TestStdioRelaySendsNothingToASquattingPipe(t *testing.T) {
	name, conns, bytesIn := squatter(t)
	servicePid := windows.GetCurrentProcessId() + 1 // the SCM names another process
	dial := func(ctx context.Context) (net.Conn, error) {
		return dialVerified(ctx, name, func() (uint32, error) { return servicePid, nil })
	}
	notRunning := func(err error) (string, string, bool) { return err.Error(), "", true }
	var tokens atomic.Int32
	bearer := func(context.Context) (string, error) { tokens.Add(1); return winToken, nil }
	lines := []string{winInit, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`}

	// 1. The probe at start finds the squatter: degraded, with the Windows steps.
	down := &OwnerChannel{Where: name, Noun: "pipe", Check: func() error { return nil }, NotRunning: notRunning, Dial: dial,
		Probe: func(ctx context.Context) (ListenerState, bool) {
			return probeOwnerOverConn(ctx, ListenerState{URL: "pipe:" + name}, dial), true
		},
		Instructions: WindowsDownInstructions, StartCommand: WindowsInstallCommand, CheckCommand: WindowsCheckCommand}
	got := winSpeak(t, &StdioRelay{Platform: winPlatform, Channel: down, Log: io.Discard, Bearer: bearer}, lines...)
	if ins, _ := winResult(t, got[1])["instructions"].(string); ins != WindowsDownInstructions {
		t.Errorf("a squatted pipe was not answered with the Windows steps: %q", ins)
	}

	// 2. The probe passed and the door was swapped before the request.
	swapped := &OwnerChannel{Where: name, Noun: "pipe", Check: func() error { return nil }, NotRunning: notRunning, Dial: dial,
		Probe: func(context.Context) (ListenerState, bool) {
			return ListenerState{Status: statusPass, State: "listening"}, true
		}}
	var errb bytes.Buffer
	got = winSpeak(t, &StdioRelay{Platform: winPlatform, Channel: swapped, Log: &errb, Bearer: bearer}, lines...)
	for _, id := range []float64{1, 2} {
		e, _ := got[id]["error"].(map[string]any)
		if e == nil || !strings.Contains(e["message"].(string), "not the cilockd service") {
			t.Errorf("request %v through a squatted pipe answered %v", id, got[id])
		}
	}
	if n, b := conns.Load(), bytesIn.Load(); b != 0 {
		t.Fatalf("the squatter read %d bytes over %d connections: the verified dial sent before it checked", b, n)
	}
	if strings.Contains(errb.String(), winToken) {
		t.Errorf("the relay's log carries the agent token")
	}
}

// With the service absent, the pipe probe says there is no door to look at, so
// doctor and `daemon status` fall back to the loopback port; and the channel's
// check says why, for the degraded server.
func TestOwnerPipeProbeWithNoServiceFindsNoDoor(t *testing.T) {
	if _, err := serviceProcessID(DaemonServiceName); err == nil {
		t.Skip("a cilockd service is running on this host")
	}
	st, ok := ProbeOwnerPipe(t.Context())
	if ok {
		t.Fatalf("a door was found with no service: %+v", st)
	}
	ch, err := DefaultOwnerChannel(func(string) string { return "" }, -1)
	if err != nil || ch.Where != OwnerPipeName || ch.Noun != "pipe" {
		t.Fatalf("channel %+v, %v", ch, err)
	}
	if err := ch.Check(); err == nil || !strings.Contains(err.Error(), DaemonServiceName) {
		t.Errorf("check %v, want the service named", err)
	}
	if detail, hint, absent := ch.NotRunning(ch.Check()); !absent || detail == "" || !strings.Contains(hint, "install") {
		t.Errorf("NotRunning for a service that is not installed: %q %q %v", detail, hint, absent)
	}
	if _, err := ch.Dial(t.Context()); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("dial %v, want the refusal before any connection", err)
	}
}
