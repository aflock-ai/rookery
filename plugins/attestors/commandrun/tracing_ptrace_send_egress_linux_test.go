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
	"testing"

	"golang.org/x/sys/unix"
)

// #14848: #14831's send matrix under the ptrace backend. Before the fix the
// ptrace handler decoded only sendto's dest_addr, never sendmsg's msg_name or
// sendmmsg's vector, and dropped a sendto whose dest_addr it could not read,
// so an unconnected UDP send through either call, or through a destination
// the tracer failed to read, left the trace reading as no egress.
func TestPtraceSendEgress(t *testing.T) {
	keepBuildPrivileged(t) // the raw and packet cases need CAP_NET_RAW
	cases := []struct {
		name  string
		cases []sendEgressCase // one tracee run; every case must be recorded
	}{
		{"sendto/v4-unconnected", []sendEgressCase{{mode: "v4-unconnected", family: FamilyIPv4, address: "192.0.2.1", port: 9999}}},
		{"sendto/v6-unconnected", []sendEgressCase{{mode: "v6-unconnected", family: FamilyIPv6, address: "::1", port: 9997}}},
		{"sendto/v4-dns", []sendEgressCase{{mode: "v4-dns", family: FamilyIPv4, address: "192.0.2.53", port: 53, dns: true}}},
		{"sendto/v6-dns", []sendEgressCase{{mode: "v6-dns", family: FamilyIPv6, address: "::1", port: 53, dns: true}}},
		{"sendto/raw", []sendEgressCase{{mode: "raw", family: FamilyIPv4, address: "192.0.2.2", port: 0}}},
		{"sendto/packet", []sendEgressCase{{mode: "packet", family: socketFamilyName(unix.AF_PACKET), anyAddr: true}}},
		{"sendto/short-addr", []sendEgressCase{{mode: "v4-short-addr", family: FamilyNotObservable, address: HostNotObservable}}},
		{"sendto/bad-addr", []sendEgressCase{{mode: "sendto-bad-addr", family: FamilyNotObservable, address: HostNotObservable}}},
		{"sendmsg/v4-unconnected", []sendEgressCase{{mode: "v4-sendmsg", family: FamilyIPv4, address: "192.0.2.5", port: 7003}}},
		{"sendmsg/v6-unconnected", []sendEgressCase{{mode: "v6-sendmsg", family: FamilyIPv6, address: "::1", port: 9995}}},
		{"sendmsg/v4-dns", []sendEgressCase{{mode: "v4-dns-sendmsg", family: FamilyIPv4, address: "192.0.2.54", port: 53, dns: true}}},
		{"sendmsg/bad-hdr", []sendEgressCase{{mode: "sendmsg-bad-hdr", family: FamilyNotObservable, address: HostNotObservable}}},
		{"sendmsg/bad-name", []sendEgressCase{{mode: "sendmsg-bad-name", family: FamilyNotObservable, address: HostNotObservable}}},
		{"sendmmsg/v4-unconnected", []sendEgressCase{
			{mode: "sendmmsg", family: FamilyIPv4, address: "192.0.2.3", port: 7001},
			{mode: "sendmmsg", family: FamilyIPv4, address: "192.0.2.4", port: 7002},
		}},
		{"sendmmsg/v6-unconnected", []sendEgressCase{
			{mode: "v6-sendmmsg", family: FamilyIPv6, address: "::1", port: 9994},
			{mode: "v6-sendmmsg", family: FamilyIPv6, address: "::1", port: 9993},
		}},
		{"sendmmsg/bad-vec", []sendEgressCase{{mode: "sendmmsg-bad-vec", family: FamilyNotObservable, address: HostNotObservable}}},
		// A connected socket's send names no destination; its connect() is
		// the record, and it must survive.
		{"connect/v4-connected", []sendEgressCase{{mode: "v4-connected", family: FamilyIPv4, address: "127.0.0.1", port: 9998, syscalls: []string{"connect"}}}},
		{"connect/v6-connected", []sendEgressCase{{mode: "v6-connected", family: FamilyIPv6, address: "::1", port: 9996, syscalls: []string{"connect"}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			procs := runSendEgressTraceeUnder(t, "ptrace", c.cases[0].mode)
			for _, tc := range c.cases {
				if tc.syscalls == nil {
					tc.syscalls = []string{sendSyscall}
				}
				assertSendEgress(t, procs, tc)
			}
		})
	}
}

// Local IPC under ptrace: an AF_UNIX datagram and a netlink request may be
// recorded, as ptrace always has, but only under families a consumer
// classifies as local, so they never count as egress.
func TestPtraceSendEgress_LocalIPCIsNotEgress(t *testing.T) {
	procs := runSendEgressTraceeUnder(t, "ptrace", "local")
	for _, p := range procs {
		if p.Network == nil {
			continue
		}
		for _, c := range p.Network.Connections {
			if c.Syscall != sendSyscall {
				continue
			}
			switch ClassifySocketFamily(c.Family) {
			case FamilyClassUnix, FamilyClassNonRemote:
			default:
				t.Errorf("local IPC recorded as possible egress: %+v\nconnections:\n%s", c, summarizeConnections(procs))
			}
		}
	}
}
