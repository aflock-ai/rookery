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

package nodeclient

import (
	"errors"
	"net"
)

// errUnsupportedPlatform is every platform-specific step's answer where the
// node client has no implementation. The node is Linux-only and the client
// also runs on macOS; elsewhere (Windows) cilock must still build, and a
// launch is refused rather than trusting a peer or a file it cannot check.
var errUnsupportedPlatform = errors.New("cilock launch is unsupported on this platform")

// peerUID refuses: there is no peer credential to read, and no uid is
// assumed in its place.
func peerUID(net.Conn) (int, error) { return -1, errUnsupportedPlatform }

// outfile has no descriptor-relative implementation here, so it is never
// claimed.
type outfile struct{}

func claimOutfile(string) (*outfile, error) { return nil, errUnsupportedPlatform }

func (*outfile) commit([]byte) error { return errUnsupportedPlatform }

func (*outfile) discard() {}
