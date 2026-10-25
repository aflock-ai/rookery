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
	"net"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// errNoDarwinBackend is the sign.sock peer check until it lands
// (macos-es-observer.md section 13.2, 5d-3c). It refuses: nothing is read
// from a Linux source or filled from configuration.
var errNoDarwinBackend = errors.New("the darwin node backend is not built yet")

func (d *SignerDoor) checkPeer(context.Context, unitManager, Launch, *net.UnixConn) (string, error) {
	return nodeevidence.RefuseSignerPeer, errNoDarwinBackend
}
