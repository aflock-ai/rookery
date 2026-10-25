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

package nodelaunch

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
)

// checkCtlPeer admits only the unit's main process running as the agent:
// the shim is the unit's ExecStart, and it execs the agent in place.
func (CtlHandshake) checkCtlPeer(_ context.Context, peer PeerCred, l *Launch) error {
	if peer.PID != int(l.MainPID) || peer.UID != l.UID {
		return fmt.Errorf("control peer is pid %d uid %d, not the unit's main pid %d as uid %d", peer.PID, peer.UID, l.MainPID, l.UID)
	}
	return nil
}

// checkHello and afterGo hold a Mac agent to its image (ctlpeer_darwin.go).
// The Linux shim execs the descriptor it measured (safefs.Exec), so there is
// nothing more to check here.
func (CtlHandshake) checkHello(Launch, nodectl.Hello) error { return nil }

func (CtlHandshake) afterGo(io.Reader, Launch, nodectl.Hello) error { return nil }

// held is the darwin sandbox reading's pid hold; Linux reads no sandbox.
func (CtlHandshake) held(*bufio.Reader, net.Conn) error { return nil }
