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

//go:build windows

package cilockd

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, which winsock2.h defines as
// ((int)(~SO_REUSEADDR)). x/sys/windows does not name it; the native test reads
// the option back, so a wrong value fails there rather than binding unprotected.
const soExclusiveAddrUse = ^windows.SO_REUSEADDR

// listenControl sets SO_EXCLUSIVEADDRUSE before bind. Go sets neither it nor
// SO_REUSEADDR on a Windows listener, and Microsoft's guidance is that every
// server sets it: without it another socket that sets SO_REUSEADDR can bind
// the same address and take connections meant for the daemon
// (docs/design/cilockd/windows.md §5.4, W02).
func listenControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
	}); err != nil {
		return err
	}
	return serr
}
