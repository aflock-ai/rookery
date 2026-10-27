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
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

func loopbackListener(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// U-W6: both table classes decode on this architecture: the pair this test
// opens is found in each, with this process's pid, and the module-class row
// carries a bind timestamp.
func TestWindowsTCPTableLayoutOnThisArch(t *testing.T) {
	ln := loopbackListener(t)
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	srv, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	cl := c.LocalAddr().(*net.TCPAddr).AddrPort()
	sl := srv.LocalAddr().(*net.TCPAddr).AddrPort()
	self := windows.GetCurrentProcessId()
	for _, module := range []bool{true, false} {
		rows, err := readTable(module)
		if err != nil {
			t.Fatalf("module=%v: %v", module, err)
		}
		m := rowsFor(rows, cl, sl)
		if len(m) != 1 || m[0].pid != self || m[0].state != winTCPStateEstab || (module && m[0].created == 0) {
			t.Errorf("module=%v: rows for %s->%s: %+v (self pid %d)", module, cl, sl, m, self)
		}
	}
}
