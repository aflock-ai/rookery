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

//go:build !linux && !darwin

package cilockd

import (
	"errors"
	"net"
	"runtime"
)

// Off Linux and macOS there is no peer lookup in this phase, so the
// self-test fails and the daemon serves only the failed status reply. The
// Windows lookup (GetExtendedTcpTable) narrows this file's constraint
// further when it lands.
var errNoLookup = errors.New("cilockd: no kernel peer lookup on " + runtime.GOOS + " in this phase")

// NewPeerLookup has no implementation on this OS yet; it always refuses.
func NewPeerLookup() (PeerLookup, error) { return nil, errNoLookup }

func systemSelfCheck(_, _ *net.TCPConn) error { return errNoLookup }

func osBuild() string { return runtime.GOOS }
