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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memListener is a listener whose connections are handed in by the test: the
// stand-in for a door that is not a Unix socket (the Windows pipe), so the
// relay's use of an OwnerChannel is exercised on every host.
type memListener struct {
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func newMemListener() *memListener {
	return &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *memListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *memListener) Addr() net.Addr { return &net.UnixAddr{Name: "mem", Net: "unix"} }

// dial is the channel's Dial: a connection to the server end the test serves.
func (l *memListener) dial(ctx context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.conns <- b:
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// channelWith serves h behind a channel named like the Windows pipe, and counts
// the dials the relay makes through it.
func channelWith(t *testing.T, h http.Handler) (*OwnerChannel, *atomic.Int32) {
	t.Helper()
	ln := newMemListener()
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	var dials atomic.Int32
	ch := &OwnerChannel{
		Where: OwnerPipeName, Noun: "pipe",
		Check:      func() error { return nil },
		NotRunning: func(err error) (string, string, bool) { return err.Error(), "", true },
		Dial: func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			return ln.dial(ctx)
		},
		Probe: func(ctx context.Context) (ListenerState, bool) {
			return probeOwnerOverConn(ctx, ListenerState{URL: "pipe:" + OwnerPipeName}, ln.dial), true
		},
		Instructions: DownInstructions,
		StartHint:    "start it with `" + StartCommand + "`",
		StartCommand: StartCommand,
		CheckCommand: CheckCommand,
	}
	return ch, &dials
}

// cilockdLike answers the protocol probe the way cilockd does and echoes a
// result for every other request, recording the token header it was sent.
func cilockdLike(tokens *atomic.Value) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, "1")
		if r.Method == http.MethodGet {
			return
		}
		b, _ := io.ReadAll(r.Body)
		if tokens != nil && strings.Contains(string(b), "tools/list") {
			tokens.Store(r.Header.Get(AgentTokenHeader))
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(string(b), `notifications/`):
			w.WriteHeader(http.StatusAccepted)
		case strings.Contains(string(b), `"initialize"`):
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"cilockd"}}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"status"}]}}`))
		}
	})
}

// A session over a channel that is not a Unix socket: initialize and tools/list
// are answered, every request goes through the channel's own dial, and the
// agent's token is carried on the call the daemon relays.
func TestStdioRelayCarriesASessionOverAnOwnerChannel(t *testing.T) {
	var tok atomic.Value
	ch, dials := channelWith(t, cilockdLike(&tok))
	r := &StdioRelay{Platform: testPlatform, Channel: ch, Bearer: tokenOf(agentToken, nil), Log: io.Discard}
	got := speak(t, r, initLine, initedMsg, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if len(got) != 2 {
		t.Fatalf("%d answers, want one each for initialize and tools/list: %v", len(got), got)
	}
	if tools, _ := result(t, answer(t, got, float64(2)))["tools"].([]any); len(tools) != 1 {
		t.Fatalf("tools/list answered %v", got)
	}
	if info, _ := result(t, answer(t, got, float64(1)))["serverInfo"].(map[string]any); info["name"] != "cilockd" {
		t.Fatalf("initialize answered %v", got)
	}
	if tok.Load() != agentToken {
		t.Errorf("the daemon saw token %v on tools/list, want the agent's", tok.Load())
	}
	// One probe at start and one dial per request, all through the channel: the
	// relay owns no other road to the daemon.
	if n := dials.Load(); n < 2 {
		t.Errorf("%d dials through the channel for two requests", n)
	}
}

// A channel that refuses its far end is never written to: the squatting server
// sees no connection and so no bytes, and the agent's token is not sent.
func TestStdioRelayWritesNothingWhenTheChannelRefusesItsFarEnd(t *testing.T) {
	ln := newMemListener()
	var conns, heard atomic.Int64
	go func() {
		for {
			select {
			case c := <-ln.conns:
				conns.Add(1)
				go func() {
					buf := make([]byte, 4096)
					for {
						n, err := c.Read(buf)
						heard.Add(int64(n))
						if err != nil {
							return
						}
					}
				}()
			case <-ln.done:
				return
			}
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	refused := errors.New("the pipe is served by process 4242, not the cilockd service")
	ch := &OwnerChannel{
		Where: OwnerPipeName, Noun: "pipe",
		Check:      func() error { return nil },
		NotRunning: func(error) (string, string, bool) { return "", "", false },
		// Like dialVerified: connect, check who serves it, and close without a
		// write when it is not the service.
		Dial: func(ctx context.Context) (net.Conn, error) {
			c, err := ln.dial(ctx)
			if err != nil {
				return nil, err
			}
			_ = c.Close()
			return nil, refused
		},
		// The probe passed, then the door was swapped: the race the dial check is for.
		Probe: func(context.Context) (ListenerState, bool) {
			return ListenerState{Status: statusPass, State: "listening"}, true
		},
	}
	r := &StdioRelay{Platform: testPlatform, Channel: ch, Log: io.Discard, Bearer: tokenOf(agentToken, nil)}
	got := speak(t, r, initLine, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	for _, id := range []float64{1, 2} {
		e, _ := answer(t, got, id)["error"].(map[string]any)
		if e == nil || !strings.Contains(e["message"].(string), "not the cilockd service") {
			t.Errorf("request %v answered %v, want the refusal", id, answer(t, got, id))
		}
	}
	if conns.Load() == 0 {
		t.Fatal("the dial under test never reached the server, so the byte count below proves nothing")
	}
	if n := heard.Load(); n != 0 {
		t.Errorf("the refused server read %d bytes", n)
	}
}

// The probe's reading of what answers on a verified connection.
func TestProbeOwnerOverConn(t *testing.T) {
	st := ListenerState{URL: "pipe:" + OwnerPipeName}
	serve := func(h http.Handler) func(context.Context) (net.Conn, error) {
		ln := newMemListener()
		srv := &http.Server{Handler: h}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
		return ln.dial
	}
	if got := probeOwnerOverConn(t.Context(), st, serve(cilockdLike(nil))); got.Status != statusPass || got.State != "listening" {
		t.Errorf("a cilockd answered %+v", got)
	}
	plain := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if got := probeOwnerOverConn(t.Context(), st, serve(plain)); got.Status != statusFail || got.State != stateWrongProtocol {
		t.Errorf("a server without the protocol header answered %+v", got)
	}
	refuse := func(context.Context) (net.Conn, error) { return nil, os.ErrPermission }
	if got := probeOwnerOverConn(t.Context(), st, refuse); got.Status != statusFail || got.State != "refused" || !strings.Contains(got.Detail, "permission denied") {
		t.Errorf("a refused dial answered %+v", got)
	}
}

// A probe that finds no door says "not installed" only where the channel can
// know that (the Windows service); an absent Unix socket carries no kind, so
// cilockd_status never calls a stopped, installed daemon not-installed.
func TestDownKindOfAnAbsentDoorIsTheChannels(t *testing.T) {
	for _, c := range []struct{ absent, want string }{{"", ""}, {DownNotInstalled, DownNotInstalled}} {
		ch := &OwnerChannel{Where: "x", Noun: "pipe", Check: func() error { return errors.New("gone") },
			Probe:      func(context.Context) (ListenerState, bool) { return ListenerState{}, false },
			AbsentKind: c.absent, Instructions: DownInstructions}
		r := &StdioRelay{Platform: testPlatform, Channel: ch, Log: io.Discard}
		got := speak(t, r, initLine, callArgs(3, DownTool, map[string]any{}))
		sc := result(t, answer(t, got, float64(3)))["structuredContent"].(map[string]any)
		if sc["state"] != c.want {
			t.Errorf("absent kind %q: state %v, want %q", c.absent, sc["state"], c.want)
		}
	}
}

// A timeout, an access refusal, a pipe that is not the service and the
// service speaking another protocol are four states, and only the refusal is
// about the account (#25477): the dial verified the server is the service, so
// a protocol mismatch is a version skew, never another account's cilockd.
func TestProbeOwnerOverConnKinds(t *testing.T) {
	st := ListenerState{URL: "pipe:x"}
	serve := func(h http.Handler) func(context.Context) (net.Conn, error) {
		ln := newMemListener()
		srv := &http.Server{Handler: h}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
		return ln.dial
	}
	for _, header := range []string{"", "2", "0"} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if header != "" {
				w.Header().Set(ProtocolHeader, header)
			}
		})
		got := probeOwnerOverConn(t.Context(), st, serve(h))
		if got.Kind != DownProtocolMismatch || got.State != stateWrongProtocol || got.Status != statusFail {
			t.Errorf("the service answering protocol %q: %+v", header, got)
		}
		if strings.Contains(got.Detail, "not cilockd") || !strings.Contains(got.Detail, fmt.Sprintf("%q", header)) {
			t.Errorf("protocol %q: the detail does not name what answered: %q", header, got.Detail)
		}
	}
	// A server error that names no version is the service failing, not a
	// version skew; one that names another version is still the skew (#25520).
	for _, code := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
		got := probeOwnerOverConn(t.Context(), st, serve(h))
		if got.Kind != DownServiceError || got.State != stateServiceError || got.Status != statusFail ||
			!strings.Contains(got.Detail, strconv.Itoa(code)) || !strings.Contains(got.Detail, "no "+ProtocolHeader) || strings.Contains(got.Detail, "versions") {
			t.Errorf("a headerless %d: %+v", code, got)
		}
	}
	// A server error that names this cilock's own version is the service
	// failing too, never a pass; a 4xx with that header is still the service
	// answering (#25583).
	current := strconv.Itoa(ProtocolVersion)
	for _, code := range []int{500, 503, 599} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(ProtocolHeader, current)
			w.WriteHeader(code)
		})
		got := probeOwnerOverConn(t.Context(), st, serve(h))
		if got.Kind != DownServiceError || got.State != stateServiceError || got.Status != statusFail ||
			!strings.Contains(got.Detail, strconv.Itoa(code)) || strings.Contains(got.Detail, "versions") {
			t.Errorf("a %d naming protocol %s: %+v", code, current, got)
		}
	}
	for _, code := range []int{http.StatusNotFound, 499} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(ProtocolHeader, current)
			w.WriteHeader(code)
		})
		if got := probeOwnerOverConn(t.Context(), st, serve(h)); got.Status != statusPass || got.State != stateListening || got.Kind != "" {
			t.Errorf("a %d naming protocol %s: %+v", code, current, got)
		}
	}
	skew := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(ProtocolHeader, "2")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	if got := probeOwnerOverConn(t.Context(), st, serve(skew)); got.Kind != DownProtocolMismatch {
		t.Errorf("a 503 naming protocol 2: %+v", got)
	}
	if got := probeOwnerOverConn(t.Context(), st, func(context.Context) (net.Conn, error) { return nil, os.ErrPermission }); got.Kind != DownPipeRefused {
		t.Errorf("a refusal: %+v", got)
	}
	reset := func(context.Context) (net.Conn, error) { return nil, errors.New("connection reset by peer") }
	if got := probeOwnerOverConn(t.Context(), st, reset); got.Kind != DownUnresponsive {
		t.Errorf("a connection reset says nothing about ownership: %+v", got)
	}
	notService := func(context.Context) (net.Conn, error) { return nil, fmt.Errorf("pipe x: %w", ErrNotTheService) }
	if got := probeOwnerOverConn(t.Context(), st, notService); got.Kind != DownNotTheService {
		t.Errorf("a pipe that is not the service: %+v", got)
	}
	hang := func(ctx context.Context) (net.Conn, error) { a, _ := net.Pipe(); return a, nil }
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if got := probeOwnerOverConn(ctx, st, hang); got.Kind != DownUnresponsive {
		t.Errorf("a server that never answers: %+v", got)
	}
}
