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

//go:build unix && !linux && !darwin

package cilockd

import (
	"net"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

const ownerPeerSource = mcptools.VerifiedBySoPeer

// lockDir has no lock on this OS, where the owner socket does not run anyway.
func lockDir(string) (func(), error) { return func() {}, nil }

// peerCredOf has no reading on this OS: every connection is closed.
func peerCredOf(*net.UnixConn) (ownerPeer, error) {
	return ownerPeer{}, errOwnerSocketUnsupported
}
