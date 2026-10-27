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

// The TCP owner tables behind a Windows caller lookup (docs/design/cilockd/
// windows.md §4.1 steps 2 to 4, W05): one bounded read of each table class,
// decoded by parseWinTCPTable.

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// TCP_TABLE_CLASS values (iprtrmib.h) and the read bound.
const (
	tcpTableOwnerPIDAll    = 5
	tcpTableOwnerModuleAll = 8
	maxTableReads          = 8
)

// readTCPTable returns one AF_INET snapshot of class. The table can grow
// between the size probe and the read, so an ERROR_INSUFFICIENT_BUFFER is
// retried with the size the call reported, a bounded number of times.
func readTCPTable(class uint32) ([]byte, error) {
	if err := procGetExtendedTcpTable.Find(); err != nil {
		return nil, err
	}
	size := uint32(16 << 10)
	for i := 0; i < maxTableReads; i++ {
		buf := make([]byte, size)
		// The documented GetExtendedTcpTable call: buf is live and size is
		// its length for the duration of the call.
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), //nolint:gosec // see above
			0, windows.AF_INET, uintptr(class), 0)
		switch e := syscall.Errno(r); e { //nolint:gosec // a DWORD status code
		case 0:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += size / 4
		default:
			return nil, fmt.Errorf("GetExtendedTcpTable class %d: %w", class, e)
		}
	}
	return nil, fmt.Errorf("GetExtendedTcpTable class %d kept outgrowing its buffer", class)
}

func readTable(moduleClass bool) ([]winTCPRow, error) {
	class := uint32(tcpTableOwnerPIDAll)
	if moduleClass {
		class = tcpTableOwnerModuleAll
	}
	b, err := readTCPTable(class)
	if err != nil {
		return nil, err
	}
	return parseWinTCPTable(b, moduleClass)
}
