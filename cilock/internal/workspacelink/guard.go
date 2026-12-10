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

package workspacelink

import (
	"errors"
	"io"
	"sync/atomic"
	"time"
)

// StandardIdleTimeout is how long a peer may go without sending a byte, or
// without taking one we send, before the session is dropped.
const StandardIdleTimeout = 30 * time.Second

// deadliner is what a net.Conn, a QUIC stream and a net.Pipe all provide. A
// link that offers no deadlines (a bytes.Buffer in a test) is served as before.
type deadliner interface {
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// guard puts a deadline on every Read and Write the session makes, which is
// what keeps an idle or dripping peer from holding the workspace lock. Each
// call may take at most idle; until, when set, is an absolute cap on top (the
// time to present a grant, and the grant's own life while a bundle arrives).
// ReadHeader and io.CopyN need no changes: they only ever read through this.
type guard struct {
	rw    io.ReadWriter
	d     deadliner
	idle  time.Duration
	until time.Time
	dead  atomic.Bool
	// running lifts the idle bound on reads while a step runs: the agent
	// sends nothing then but a Cancel, and a dead link is the transport's to
	// detect (QUIC's idle timeout under its keep-alives). Writes keep it, so
	// an agent that stops taking the stream is still dropped.
	running atomic.Bool
	// halt fails reads, checked after each read deadline is set, so a read
	// that arms after an interrupt cannot replace the interrupt's deadline.
	halt atomic.Bool
}

var errHalted = errors.New("workspacelink: read interrupted")

var errAborted = errors.New("workspacelink: session cancelled")

// arm sets the deadline for the next call. The flag is checked again after the
// deadline is set, so an abort that lands in between is not undone.
func (g *guard) arm(set func(time.Time) error) error {
	if g.d == nil {
		return nil
	}
	if g.dead.Load() {
		return errAborted
	}
	if err := set(g.deadline()); err != nil {
		return err
	}
	if g.dead.Load() {
		return errAborted
	}
	return nil
}

func (g *guard) deadline() time.Time {
	t := time.Now().Add(g.idle)
	if !g.until.IsZero() && g.until.Before(t) {
		return g.until
	}
	return t
}

func (g *guard) Read(p []byte) (int, error) {
	if err := g.arm(func(t time.Time) error {
		if g.running.Load() {
			t = time.Time{}
		}
		if err := g.d.SetReadDeadline(t); err != nil {
			return err
		}
		if g.halt.Load() {
			return errHalted
		}
		return nil
	}); err != nil {
		return 0, err
	}
	return g.rw.Read(p)
}

func (g *guard) Write(p []byte) (int, error) {
	if err := g.arm(func(t time.Time) error { return g.d.SetWriteDeadline(t) }); err != nil {
		return 0, err
	}
	return g.rw.Write(p)
}

// abort makes every pending and future Read and Write fail now.
func (g *guard) abort() {
	g.dead.Store(true)
	if g.d != nil {
		_ = g.d.SetReadDeadline(time.Unix(1, 0))
		_ = g.d.SetWriteDeadline(time.Unix(1, 0))
	}
}
