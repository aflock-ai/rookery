// jade:ring local
// Copyright 2026 The Rookery Contributors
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

//go:build linux

package commandrun

import (
	"os"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The raw and packet rows of the matrix skip on a host that denies the tracee
// CAP_NET_RAW, so their decoding is also pinned here against this process's
// own memory, along with the one-row-per-destination rule: a repeated send
// adds neither a second connection nor a second DNSLookup.
func TestPtraceSendDecode_PacketRawAndDedup(t *testing.T) {
	p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	pid := os.Getpid()

	ll := unix.RawSockaddrLinklayer{Family: unix.AF_PACKET, Ifindex: 1, Halen: 6}
	p.handleSendto(pid, 3, uintptr(unsafe.Pointer(&ll)), unsafe.Sizeof(ll))

	raw := unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: [4]byte{192, 0, 2, 2}}
	p.handleSendto(pid, 4, uintptr(unsafe.Pointer(&raw)), unsafe.Sizeof(raw))

	dns := unix.RawSockaddrInet4{Family: unix.AF_INET, Port: 53 << 8, Addr: [4]byte{192, 0, 2, 53}}
	for range 3 {
		p.handleSendto(pid, 5, uintptr(unsafe.Pointer(&dns)), unsafe.Sizeof(dns))
	}
	runtime.KeepAlive(&ll)
	runtime.KeepAlive(&raw)
	runtime.KeepAlive(&dns)

	procs := []ProcessInfo{*p.getProcInfo(pid)}
	for _, tc := range []sendEgressCase{
		{mode: "packet", family: FamilyPacket, anyAddr: true},
		{mode: "raw", family: FamilyIPv4, address: "192.0.2.2"},
		{mode: "dns", family: FamilyIPv4, address: "192.0.2.53", port: 53, dns: true},
	} {
		tc.syscalls = []string{sendSyscall}
		assertSendEgress(t, procs, tc)
	}
	if n := len(procs[0].Network.Connections); n != 3 {
		t.Errorf("connections = %d, want 3 (one per destination):\n%s", n, summarizeConnections(procs))
	}
	if n := len(procs[0].Network.DNSLookups); n != 1 {
		t.Errorf("DNSLookups = %d, want 1 for three sends to one server", n)
	}
}

// The kernel reads sendmmsg's vlen as an unsigned int. A register whose high
// bits are set must be read the same way, so an unreadable vector is still
// counted rather than turning into a negative count that records nothing.
func TestPtraceSendmmsg_VlenHighBitsStillCounted(t *testing.T) {
	p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
	pid := os.Getpid()
	p.handleSendmmsg(pid, 3, 8, ^uintptr(0))
	procs := []ProcessInfo{*p.getProcInfo(pid)}
	tc := sendEgressCase{mode: "vlen-high-bits", family: FamilyNotObservable, address: HostNotObservable, syscalls: []string{sendSyscall}}
	assertSendEgress(t, procs, tc)
}
