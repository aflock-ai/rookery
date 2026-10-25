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

//go:build darwin

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// checkPeer is a Mac box's sign.sock peer check (macos-es-observer.md
// section 13.2, 5d-3c): the kernel's euid for the peer (LOCAL_PEERCRED) is
// the agent's, and the box job is still on the run and pid the receipt was
// issued for. Nothing the peer sent is read first.
//
// It cannot place the peer inside the box: a Mac has no cgroup, and the ES
// observer names the box's process tree only when the session ends. So any
// process running as the agent uid that reaches the socket passes, and the
// receipt says so: its signer_peer_placement row is declared, never
// observed (nodeevidence.SignerPeerPlacementProven). What upgrades it is
// M6, the ES tree placing each signing peer, which lands with 5e.
func (d *SignerDoor) checkPeer(ctx context.Context, units unitManager, l Launch, c *net.UnixConn) (string, error) {
	peer, err := peerCred(c)
	if err != nil {
		return nodeevidence.RefuseSignerPeer, errors.New("the peer's credentials could not be read")
	}
	if peer.UID != l.UID {
		return nodeevidence.RefuseSignerPeer, fmt.Errorf("peer uid %d is not the launch's uid %d", peer.UID, l.UID)
	}
	st, err := units.State(ctx, l.User)
	if err != nil || st.ActiveState != stateActive || st.InvocationID != l.InvocationID || st.MainPID != l.MainPID {
		return nodeevidence.RefuseSignerLaunchEnded, errors.New("the launch's box job is no longer the run it was issued for")
	}
	return "", nil
}
