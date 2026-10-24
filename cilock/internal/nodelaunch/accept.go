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
	"time"
)

// Concurrent connections each listener serves. A connection past the cap is
// closed at once, so no number of idle clients can hold more descriptors
// than this. node.sock keeps a --wait connection open for the agent's life;
// one launch per agent user bounds those well below its cap.
const (
	maxLaunchConns = 64
	maxStatusConns = 16
)

// acceptBackoffMax caps the wait after a failed Accept.
var acceptBackoffMax = time.Second

// acceptLoop serves ln until ctx ends, at most limit connections at a time.
// A failed Accept (EMFILE when descriptors run out, or any other) is retried
// after a growing pause rather than ending the listener: the socket must
// outlast a burst that exhausted the process for a moment. Only ctx ending,
// or the listener being closed, returns.
func acceptLoop(ctx context.Context, ln net.Listener, limit int, handle func(net.Conn)) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	slots := make(chan struct{}, limit)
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
			_ = c.Close() // over the cap: refused at once, never held
			continue
		}
		go func() {
			defer func() { <-slots }()
			handle(c)
		}()
	}
}
