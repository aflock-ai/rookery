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
	"encoding/binary"
	"fmt"
	"net/netip"
)

// GetExtendedTcpTable's two AF_INET table classes, decoded from bytes
// (docs/design/cilockd/windows.md §4.1 step 3, W04). No build tag: the
// parser is tested on every host and, compiled, on both Windows
// architectures. Layout per tcpmib.h.
// Row sizes and the module table's 8-byte header are pinned by a test and
// read back on both Windows architectures (U-W6).
const (
	winTCPStateEstab     = 5   // MIB_TCP_STATE_ESTAB
	winPIDRowLen         = 24  // MIB_TCPROW_OWNER_PID: six DWORDs
	winPIDTableHeader    = 4   // dwNumEntries
	winModuleRowLen      = 160 // MIB_TCPROW_OWNER_MODULE: six DWORDs, LARGE_INTEGER, ULONGLONG[16]
	winModuleTableHeader = 8   // dwNumEntries, padded to the rows' 8-byte alignment
)

// winTCPRow is one decoded row. created is the row's liCreateTimestamp, a
// FILETIME (100 ns since 1601); the pid-class table has none and leaves it 0.
type winTCPRow struct {
	local, remote netip.AddrPort
	state, pid    uint32
	created       int64
}

// parseWinTCPTable decodes a table of either class. Every row is decoded or
// the whole table is refused: a skipped row could be the second row that
// makes a lookup ambiguous. A port is the first two bytes of its DWORD, in
// network byte order. The other two are not read: Microsoft documents them as
// possibly uninitialized (MIB_TCPROW_OWNER_PID, dwLocalPort), so a value
// there says nothing about the row.
func parseWinTCPTable(b []byte, moduleClass bool) ([]winTCPRow, error) {
	hdr, rowLen := winPIDTableHeader, winPIDRowLen
	if moduleClass {
		hdr, rowLen = winModuleTableHeader, winModuleRowLen
	}
	if len(b) < hdr {
		return nil, fmt.Errorf("tcp table of %d bytes has no header", len(b))
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n > (len(b)-hdr)/rowLen {
		return nil, fmt.Errorf("tcp table claims %d rows in %d bytes", n, len(b))
	}
	rows := make([]winTCPRow, 0, n)
	for i := 0; i < n; i++ {
		r := b[hdr+i*rowLen : hdr+(i+1)*rowLen]
		le := binary.LittleEndian
		row := winTCPRow{
			state:  le.Uint32(r[0:]),
			local:  netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), binary.BigEndian.Uint16(r[8:])),
			remote: netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[12:16])), binary.BigEndian.Uint16(r[16:])),
			pid:    le.Uint32(r[20:]),
		}
		if moduleClass {
			row.created = int64(le.Uint64(r[24:])) //nolint:gosec // a FILETIME read as the signed LARGE_INTEGER it is declared as
		}
		rows = append(rows, row)
	}
	return rows, nil
}
