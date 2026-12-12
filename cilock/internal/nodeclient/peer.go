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

package nodeclient

import (
	"errors"
	"net"
	"syscall"
)

// sockUID runs read on the connection's descriptor; anything but a unix
// socket is refused, so a peer is never assumed.
func sockUID(c net.Conn, read func(fd int) (int, error)) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return -1, errors.New("not a unix socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return -1, err
	}
	uid, rerr := -1, error(nil)
	if err := raw.Control(func(fd uintptr) { uid, rerr = read(int(fd)) }); err != nil { // #nosec G115 -- a socket fd fits an int
		return -1, err
	}
	return uid, rerr
}
