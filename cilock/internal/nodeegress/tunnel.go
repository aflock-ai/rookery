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

package nodeegress

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// run writes first (the ClientHello already read) upstream, then copies both
// ways until both have ended. clientR reads the client, buffered bytes first.
// EOF on one side half-closes the other, so a client that shuts its write
// side still gets the response. A tunnel quiet both ways for idle, or a peer
// that stops draining writes for idle, is closed both ways.
func (t *tunnel) run(client net.Conn, clientR io.Reader, upstream net.Conn, first []byte, idle time.Duration) {
	if err := t.write(upstream, first, &t.up, idle); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); t.pipe(upstream, client, clientR, &t.up, idle) }()
	go func() { defer wg.Done(); t.pipe(client, upstream, upstream, &t.down, idle) }()
	wg.Wait()
}

func (t *tunnel) write(dst net.Conn, b []byte, n *atomic.Int64, idle time.Duration) error {
	_ = dst.SetWriteDeadline(time.Now().Add(idle))
	k, err := dst.Write(b)
	n.Add(int64(k))
	if k > 0 {
		t.last.Store(time.Now().UnixNano()) // bytes that left are activity, however late
	}
	return err
}

// pipe copies src (read through srcR) to dst. A read deadline that fires
// while the other direction is moving bytes is not idleness and is renewed.
func (t *tunnel) pipe(dst, src net.Conn, srcR io.Reader, n *atomic.Int64, idle time.Duration) {
	buf := make([]byte, 32<<10)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		k, err := srcR.Read(buf)
		if k > 0 {
			t.last.Store(time.Now().UnixNano())
			if werr := t.write(dst, buf[:k], n, idle); werr != nil {
				_, _ = src.Close(), dst.Close()
				return
			}
		}
		var ne net.Error
		switch {
		case err == nil:
		case errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, t.last.Load())) < idle:
		case errors.Is(err, io.EOF):
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			} else {
				_ = dst.Close()
			}
			return
		default:
			_, _ = src.Close(), dst.Close()
			return
		}
	}
}
