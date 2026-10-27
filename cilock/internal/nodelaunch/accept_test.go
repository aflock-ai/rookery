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

//go:build linux

// jade:ring local

package nodelaunch

import (
	"context"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeListener hands out what the test queues: a conn or an Accept error.
type fakeListener struct {
	next   chan any // net.Conn or error
	closed chan struct{}
	once   sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{next: make(chan any, 256), closed: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case v := <-l.next:
		if err, ok := v.(error); ok {
			return nil, err
		}
		return v.(net.Conn), nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *fakeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *fakeListener) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

// An overload of idle clients holds at most the cap: every connection past
// it is closed at once, and the listener keeps serving once a slot frees.
func TestAcceptLoopHoldsNoMoreThanItsCap(t *testing.T) {
	const limit = 4
	ln := newFakeListener()
	release := make(chan struct{})
	var mu sync.Mutex
	held, peak := 0, 0
	handled := make(chan struct{}, 64)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- acceptLoop(ctx, ln, limit, func(c net.Conn) {
			defer func() { _ = c.Close() }()
			mu.Lock()
			held++
			peak = max(peak, held)
			mu.Unlock()
			handled <- struct{}{}
			<-release
			mu.Lock()
			held--
			mu.Unlock()
		})
	}()
	clients := make([]net.Conn, 0, 20)
	for range 20 {
		srv, cli := net.Pipe()
		clients = append(clients, cli)
		ln.next <- srv
	}
	for range limit {
		within(t, eventWait, func() struct{} { <-handled; return struct{}{} })
	}
	// A refused connection is closed at once and reads EOF; a held one stays
	// open until release. Wait for exactly the refused ones, on the events
	// themselves rather than on a read deadline that a loaded host outruns.
	eofs := make(chan struct{}, len(clients))
	for _, c := range clients {
		go func() {
			if _, err := c.Read(make([]byte, 1)); err == io.EOF {
				eofs <- struct{}{}
			}
		}()
	}
	for range 20 - limit {
		within(t, eventWait, func() struct{} { <-eofs; return struct{}{} })
	}
	mu.Lock()
	require.Equal(t, limit, peak, "every connection past the cap was closed, never handled")
	require.Equal(t, limit, held)
	mu.Unlock()

	// A slot frees only after a held handler returns, so a connection that
	// arrives first is refused like any other over the cap. Offer one until
	// a handler takes it: the listener must still be serving.
	close(release)
	within(t, eventWait, func() struct{} {
		for {
			srv, cli := net.Pipe()
			ln.next <- srv
			refused := make(chan struct{})
			go func() { _, _ = cli.Read(make([]byte, 1)); close(refused) }()
			select {
			case <-handled:
				return struct{}{}
			case <-refused:
				select {
				case <-handled: // served, and closed when its handler returned
					return struct{}{}
				default:
				}
			}
		}
	})
	cancel()
	require.ErrorIs(t, within(t, eventWait, func() error { return <-errc }), context.Canceled)
}

// EMFILE from Accept (descriptors exhausted) pauses the listener, never
// ends it: the next connection is still served.
func TestAcceptLoopOutlastsDescriptorExhaustion(t *testing.T) {
	old := acceptBackoffMax
	acceptBackoffMax = 20 * time.Millisecond
	defer func() { acceptBackoffMax = old }()
	ln := newFakeListener()
	for range 10 {
		ln.next <- syscall.EMFILE
	}
	srv, cli := net.Pipe()
	defer func() { _ = cli.Close() }()
	ln.next <- srv
	served := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- acceptLoop(ctx, ln, 1, func(c net.Conn) { _ = c.Close(); close(served) })
	}()
	within(t, eventWait, func() struct{} { <-served; return struct{}{} })
	_ = ln.Close()
	require.ErrorIs(t, within(t, eventWait, func() error { return <-errc }), net.ErrClosed)
}

// Every connection over the cap gets the busy answer, never a bare close,
// while the held ones keep their slots.
func TestServeCappedAnswersEveryOverCapConnection(t *testing.T) {
	const limit, extra = 2, 10
	ln := newFakeListener()
	hold := make(chan struct{})
	defer close(hold)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	busy := func(c net.Conn) { defer func() { _ = c.Close() }(); _, _ = c.Write([]byte("busy\n")) }
	go func() {
		_ = serveCapped(ctx, ln, limit, busy, func(c net.Conn, _ func()) { defer func() { _ = c.Close() }(); <-hold })
	}()
	answers := make(chan string, limit+extra)
	for range limit + extra {
		srv, cli := net.Pipe()
		ln.next <- srv
		go func() {
			b := make([]byte, 5)
			n, _ := io.ReadFull(cli, b)
			answers <- string(b[:n])
		}()
	}
	for range extra {
		require.Equal(t, "busy\n", within(t, eventWait, func() string { return <-answers }))
	}
	select {
	case a := <-answers:
		t.Fatalf("a held connection was answered %q", a)
	case <-time.After(50 * time.Millisecond):
	}
}

// A handler that releases its slot (a --wait launch whose result is written)
// lets the next connection be served while it keeps running.
func TestReleaseFreesTheSlotWhileTheHandlerRuns(t *testing.T) {
	ln := newFakeListener()
	hold := make(chan struct{})
	defer close(hold)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handled := make(chan struct{}, 2)
	busy := func(c net.Conn) { _ = c.Close(); t.Error("a connection was refused after the slot was released") }
	go func() {
		_ = serveCapped(ctx, ln, 1, busy, func(c net.Conn, release func()) {
			defer func() { _ = c.Close() }()
			release()
			release() // idempotent: a second call frees nothing more
			handled <- struct{}{}
			<-hold
		})
	}()
	srv1, _ := net.Pipe()
	ln.next <- srv1
	within(t, eventWait, func() struct{} { <-handled; return struct{}{} })
	srv2, _ := net.Pipe()
	ln.next <- srv2
	within(t, eventWait, func() struct{} { <-handled; return struct{}{} })
}

// The busy answers are capped too: past maxBusyReplies in flight, an
// over-cap connection is closed unanswered, so descriptors stay bounded.
func TestBusyRepliesAreCapped(t *testing.T) {
	ln := newFakeListener()
	hold := make(chan struct{})
	defer close(hold)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answering := make(chan struct{}, maxBusyReplies)
	busy := func(c net.Conn) { defer func() { _ = c.Close() }(); answering <- struct{}{}; <-hold }
	go func() {
		_ = serveCapped(ctx, ln, 1, busy, func(c net.Conn, _ func()) { defer func() { _ = c.Close() }(); <-hold })
	}()
	srv, _ := net.Pipe()
	ln.next <- srv
	for range maxBusyReplies {
		srv, _ := net.Pipe()
		ln.next <- srv
		within(t, eventWait, func() struct{} { <-answering; return struct{}{} })
	}
	srv, cli := net.Pipe()
	ln.next <- srv
	err := within(t, eventWait, func() error { _, err := cli.Read(make([]byte, 1)); return err })
	require.ErrorIs(t, err, io.EOF, "closed unanswered once the replies are at their cap")
}
