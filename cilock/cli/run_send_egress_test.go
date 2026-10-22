// jade:ring local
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

package cli

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

// TestEveryEBPFSendRecordBreaksTheNoEgressClaim pins the consumer half of
// #14821. The eBPF backend now records every datagram, raw and packet send as
// a "sendto" connection: a named IPv4 or IPv6 destination, a DNS server, a
// link-layer frame, or a destination it could not read. Each of those alone
// must keep the summary from saying no external egress was observed, and
// each must land in NetworkEgress under a label a waiver can name.
func TestEveryEBPFSendRecordBreaksTheNoEgressClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		conn commandrun.NetworkConnection
		want string
	}{
		{"udp to a non-dns port",
			commandrun.NetworkConnection{Syscall: "sendto", Family: commandrun.FamilyIPv4, Address: "192.0.2.1", Port: 9999, FD: commandrun.FDNotObservable},
			"unclassified-syscall:sendto:192.0.2.1:9999"},
		{"ipv6 dns",
			commandrun.NetworkConnection{Syscall: "sendto", Family: commandrun.FamilyIPv6, Address: "2001:db8::53", Port: 53, FD: commandrun.FDNotObservable},
			"unclassified-syscall:sendto:[2001:db8::53]:53"},
		{"packet socket",
			commandrun.NetworkConnection{Syscall: "sendto", Family: commandrun.FamilyPacket, FD: commandrun.FDNotObservable},
			"unclassified-syscall:sendto:" + commandrun.HostNotObservable},
		{"destination not read",
			commandrun.UnobservedConnection("sendto", commandrun.FDNotObservable),
			"unclassified-syscall:sendto:" + commandrun.HostNotObservable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cr := commandrun.New(commandrun.WithTracing(true))
			cr.Summary = &commandrun.TraceSummary{CaptureMode: "ebpf"}
			cr.Processes = connectsTo(tc.conn)

			s := &options.RunSummary{}
			stampNetworkObservation(s, []attestation.Attestor{cr})

			if s.Tracing == "" {
				t.Fatal("a captured trace must publish a capture mode, or the verdict below is vacuous")
			}
			if s.NoExternalNetworkEgressObserved {
				t.Fatalf("a %s send was signed as no external egress observed", tc.name)
			}
			if len(s.NetworkEgress) != 1 || s.NetworkEgress[0] != tc.want {
				t.Errorf("NetworkEgress = %#v, want [%q]", s.NetworkEgress, tc.want)
			}
		})
	}
}

// A packet socket reaches the hosts on its segment without being IP, the
// same class as AF_VSOCK, so a connect() on one is named, not unclassified.
func TestPacketFamilyIsRemoteNonIP(t *testing.T) {
	if got := commandrun.ClassifySocketFamily(commandrun.FamilyPacket); got != commandrun.FamilyClassRemoteNonIP {
		t.Fatalf("ClassifySocketFamily(%q) = %v, want FamilyClassRemoteNonIP", commandrun.FamilyPacket, got)
	}
}
