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

package cilockd

import (
	"net"
	"strconv"
)

// Caller is the OS-neutral identity of the process at the far end of an
// accepted loopback connection, as the kernel reported it (cilockd.md §3).
// UID is a string so a Windows SID fits; on Linux it is the decimal uid.
// VerifiedBy names the kernel sources that agreed. Username is resolved from
// UID for display and is never an authorization input. Cookie identifies the
// peer socket so a later check can tell it from a reused 4-tuple.
type Caller struct {
	OS         string `json:"os"`
	UID        string `json:"uid"`
	Username   string `json:"username"`
	VerifiedBy string `json:"verified_by"`
	Cookie     string `json:"cookie"`
}

// PeerLookup identifies the caller of an accepted loopback TCP connection.
// Each OS provides one through NewPeerLookup. Any error is a refusal: a
// lookup never returns a partial Caller.
type PeerLookup interface {
	Lookup(*net.TCPConn) (Caller, error)
}

// caller renders a Linux kernel answer in the OS-neutral form.
func (kp kernelPeer) caller(username string) Caller {
	return Caller{
		OS:         "linux",
		UID:        strconv.FormatUint(uint64(kp.UID), 10),
		Username:   username,
		VerifiedBy: peerSource,
		Cookie:     strconv.FormatUint(kp.Cookie, 10),
	}
}
