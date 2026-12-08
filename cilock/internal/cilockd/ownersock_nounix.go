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

//go:build !unix

package cilockd

import (
	"context"
	"io"
	"net"
)

func lookupUsername(string) string { return "" }

// Verify has nothing to verify where the owner socket is not built.
func (OwnerSocket) Verify(int) error { return errOwnerSocketUnsupported }

// ListenOwner refuses: a named pipe is the Windows follow-up.
func ListenOwner(context.Context, OwnerSocket, int) (*net.UnixListener, error) {
	return nil, errOwnerSocketUnsupported
}

// NewOwnerIdentity is an identity whose self-test always fails.
func NewOwnerIdentity(OwnerSocket, int, io.Writer) *Identity {
	return &Identity{run: func(context.Context) error { return errOwnerSocketUnsupported }}
}

type refusingListener struct{ net.Listener }

func (refusingListener) Accept() (net.Conn, error) { return nil, errOwnerSocketUnsupported }

// OwnerListener accepts nothing.
func OwnerListener(ln net.Listener, _ *Identity, _ int, _ io.Writer) net.Listener {
	return refusingListener{ln}
}

// ProbeOwnerSocket finds no socket where there is none to find.
func ProbeOwnerSocket(context.Context, OwnerSocket, int) (ListenerState, bool) {
	return ListenerState{}, false
}
