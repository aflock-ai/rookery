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

package nodelaunch

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Concurrent connections each listener serves. A connection past the cap is
// never handled, so no number of idle clients can hold more descriptors than
// the cap plus maxBusyReplies. node.sock's cap is the node's to set
// (Server.MaxLaunchConns, `cilock node serve --max-launch-conns`); a launch
// holds its slot only while its request is judged, never while --wait waits
// (serve releases it once the result is written), so the cap bounds launches
// being started at once, not agents running. Waiting connections are bounded
// by the launch registry instead: one live launch per enrolled agent.
const (
	DefaultMaxLaunchConns = 256
	maxSignConns          = 64
	maxStatusConns        = 16
	// maxBusyReplies bounds the over-cap connections being answered at once;
	// past it an over-cap connection is closed unanswered, as before.
	maxBusyReplies = 32
)

// busyReplyTimeout bounds how long one over-cap connection is held while its
// refusal is written and its request drained.
var busyReplyTimeout = 2 * time.Second

// acceptBackoffMax caps the wait after a failed Accept.
var acceptBackoffMax = time.Second

// acceptLoop serves ln until ctx ends, at most limit connections at a time,
// closing any connection over the cap unanswered.
func acceptLoop(ctx context.Context, ln net.Listener, limit int, handle func(net.Conn)) error {
	return serveCapped(ctx, ln, limit, nil, func(c net.Conn, _ func()) { handle(c) })
}

// serveCapped serves ln until ctx ends, at most limit connections at a time.
// handle may call release to give its slot back before it returns; release
// is idempotent. A connection over the cap goes to busy, when it is not nil
// and fewer than maxBusyReplies are being answered, and is otherwise closed
// at once. busy owns the connection and must bound its own time.
// A failed Accept (EMFILE when descriptors run out, or any other) is retried
// after a growing pause rather than ending the listener: the socket must
// outlast a burst that exhausted the process for a moment. Only ctx ending,
// or the listener being closed, returns.
func serveCapped(ctx context.Context, ln net.Listener, limit int, busy func(net.Conn), handle func(c net.Conn, release func())) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	slots := make(chan struct{}, limit)
	replies := make(chan struct{}, maxBusyReplies)
	backoff := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
			backoff = min(2*backoff, acceptBackoffMax)
			continue
		}
		backoff = 5 * time.Millisecond
		select {
		case slots <- struct{}{}:
		default:
			refuseOverCap(c, busy, replies)
			continue
		}
		go func() {
			var once sync.Once
			release := func() { once.Do(func() { <-slots }) }
			defer release()
			handle(c, release)
		}()
	}
}

// refuseOverCap answers c with busy when a reply slot is free, else closes it.
func refuseOverCap(c net.Conn, busy func(net.Conn), replies chan struct{}) {
	if busy == nil {
		_ = c.Close()
		return
	}
	select {
	case replies <- struct{}{}:
	default:
		_ = c.Close() // even the replies are at their cap: refused unanswered
		return
	}
	go func() {
		defer func() { <-replies }()
		busy(c)
	}()
}
