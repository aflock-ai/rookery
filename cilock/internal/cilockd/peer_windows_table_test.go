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

// jade:ring local

package cilockd

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func tableFixture() []winTCPRow {
	l, r := netip.MustParseAddrPort("127.0.0.1:7717"), netip.MustParseAddrPort("127.0.0.1:50123")
	return []winTCPRow{
		{local: l, remote: r, state: winTCPStateEstab, pid: 4100, created: 133_700_000_000_000_000},
		{local: r, remote: l, state: winTCPStateEstab, pid: 7300, created: 133_700_000_000_000_010},
		{local: netip.MustParseAddrPort("127.0.0.1:50999"), remote: l, state: 11, pid: 0},
	}
}

// The table layouts as tcpmib.h declares them: a pid-class row is 24 bytes
// after a 4-byte count; a module-class row is 160 bytes after a count padded
// to 8. Ports are network order in the low half of their DWORD.
func moduleTable(rows ...winTCPRow) []byte {
	b := make([]byte, winModuleTableHeader+len(rows)*winModuleRowLen)
	binary.LittleEndian.PutUint32(b, uint32(len(rows)))
	for i, r := range rows {
		o := b[winModuleTableHeader+i*winModuleRowLen:]
		putRow(o, r)
		binary.LittleEndian.PutUint64(o[24:], uint64(r.created))
	}
	return b
}

func pidTable(rows ...winTCPRow) []byte {
	b := make([]byte, winPIDTableHeader+len(rows)*winPIDRowLen)
	binary.LittleEndian.PutUint32(b, uint32(len(rows)))
	for i, r := range rows {
		putRow(b[winPIDTableHeader+i*winPIDRowLen:], r)
	}
	return b
}

func putRow(o []byte, r winTCPRow) {
	binary.LittleEndian.PutUint32(o[0:], r.state)
	copy(o[4:8], r.local.Addr().AsSlice())
	binary.BigEndian.PutUint16(o[8:], r.local.Port())
	copy(o[12:16], r.remote.Addr().AsSlice())
	binary.BigEndian.PutUint16(o[16:], r.remote.Port())
	binary.LittleEndian.PutUint32(o[20:], r.pid)
}

func TestWindowsTCPTableParse(t *testing.T) {
	rows := tableFixture()
	got, err := parseWinTCPTable(moduleTable(rows...), true)
	if err != nil || len(got) != len(rows) {
		t.Fatalf("module table: %v, %d rows", err, len(got))
	}
	for i := range got {
		if got[i] != rows[i] {
			t.Errorf("module row %d: %+v, want %+v", i, got[i], rows[i])
		}
	}
	pidRows := []winTCPRow{rows[0], {local: rows[1].local, remote: rows[1].remote, state: winTCPStateEstab, pid: 7300}}
	pr, err := parseWinTCPTable(pidTable(pidRows...), false)
	if err != nil || len(pr) != 2 || pr[1] != pidRows[1] {
		t.Fatalf("pid table: %v %+v", err, pr)
	}
	// Refusals: a count beyond the buffer and a buffer shorter than its header.
	over := moduleTable(rows...)
	binary.LittleEndian.PutUint32(over, uint32(len(rows)+1))
	for name, c := range map[string]struct {
		b      []byte
		module bool
	}{"count overflow": {over, true}, "no header": {[]byte{1, 0}, false}} {
		if _, err := parseWinTCPTable(c.b, c.module); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
	// A module table read as the pid class must not reproduce the rows: the
	// second row's fields that both classes carry come out different.
	if alt, err := parseWinTCPTable(moduleTable(rows...), false); err == nil && len(alt) > 1 {
		a, w := alt[1], rows[1]
		if a.local == w.local && a.remote == w.remote && a.state == w.state && a.pid == w.pid {
			t.Error("a module table read as the pid class reproduced row 1; the layouts are not distinguished")
		}
	}
}

// The two bytes after each port are documented as possibly uninitialized.
// Garbage there, in every row of both classes, must not change a port or
// refuse the table.
func TestWindowsTCPTableIgnoresBytesAbovePorts(t *testing.T) {
	rows := tableFixture()
	for _, module := range []bool{true, false} {
		b, hdr, rowLen := pidTable(rows...), winPIDTableHeader, winPIDRowLen
		if module {
			b, hdr, rowLen = moduleTable(rows...), winModuleTableHeader, winModuleRowLen
		}
		for i := range rows {
			o := b[hdr+i*rowLen:]
			o[10], o[11], o[18], o[19] = 0xde, 0xad, 0xbe, 0xef
		}
		got, err := parseWinTCPTable(b, module)
		if err != nil || len(got) != len(rows) {
			t.Fatalf("module=%v: %v, %d rows", module, err, len(got))
		}
		for i := range got {
			if got[i].local != rows[i].local || got[i].remote != rows[i].remote {
				t.Errorf("module=%v row %d: %s->%s, want %s->%s", module, i, got[i].local, got[i].remote, rows[i].local, rows[i].remote)
			}
		}
	}
}
