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
	"encoding/binary"
	"net"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// The unit half of #14821: what recordEBPFSend makes of each send event the
// security_socket_sendmsg probe can emit. The e2e half, against a real
// kernel, is tracing_ebpf_send_egress_linux_test.go.

func sendEvent(src uint16, nameLen uint32, addr []byte) *ebpf.SendEvent {
	ev := &ebpf.SendEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, SkType: unix.SOCK_DGRAM, DestSrc: src, NameLen: nameLen}
	copy(ev.Addr[:], addr)
	return ev
}

func sockaddrIn(ip string, port uint16) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b, unix.AF_INET)
	binary.BigEndian.PutUint16(b[2:], port)
	copy(b[4:], net.ParseIP(ip).To4())
	return b
}

func sockaddrIn6(ip string, port uint16) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint16(b, unix.AF_INET6)
	binary.BigEndian.PutUint16(b[2:], port)
	copy(b[8:], net.ParseIP(ip).To16())
	return b
}

func connsOf(p *ptraceContext) []NetworkConnection {
	rec := p.processes[7]
	if rec == nil || rec.Network == nil {
		return nil
	}
	return rec.Network.Connections
}

func dnsOf(p *ptraceContext) []DNSLookup {
	rec := p.processes[7]
	if rec == nil || rec.Network == nil {
		return nil
	}
	return rec.Network.DNSLookups
}

func TestRecordEBPFSendDecodesEachDestination(t *testing.T) {
	ll := make([]byte, 20) // sockaddr_ll
	binary.LittleEndian.PutUint16(ll, unix.AF_PACKET)
	for _, tc := range []struct {
		name string
		ev   *ebpf.SendEvent
		want NetworkConnection
	}{
		{"ipv4 msg_name", sendEvent(ebpf.SendDestMsgName, 16, sockaddrIn("192.0.2.1", 9999)),
			NetworkConnection{Syscall: "sendto", Family: FamilyIPv4, Address: "192.0.2.1", Port: 9999, FD: FDNotObservable}},
		{"ipv6 msg_name", sendEvent(ebpf.SendDestMsgName, 28, sockaddrIn6("2001:db8::1", 443)),
			NetworkConnection{Syscall: "sendto", Family: FamilyIPv6, Address: "2001:db8::1", Port: 443, FD: FDNotObservable}},
		{"ipv6 peer the trace never saw connect", sendEvent(ebpf.SendDestPeer, 0, sockaddrIn6("2001:db8::2", 8443)),
			NetworkConnection{Syscall: "sendto", Family: FamilyIPv6, Address: "2001:db8::2", Port: 8443, FD: FDNotObservable}},
		{"packet socket", sendEvent(ebpf.SendDestMsgName, 20, ll),
			NetworkConnection{Syscall: "sendto", Family: FamilyPacket, FD: FDNotObservable}},
		// A truncated sockaddr of a known family keeps Family empty, which
		// cilock counts as unclassified egress, as parseSockaddrEBPF does
		// for connect.
		{"ipv6 msg_name cut short", sendEvent(ebpf.SendDestMsgName, 12, sockaddrIn6("2001:db8::1", 53)),
			NetworkConnection{Syscall: "sendto", FD: FDNotObservable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newEBPFPctx()
			recordEBPFSend(p, tc.ev)
			got := connsOf(p)
			if len(got) != 1 {
				t.Fatalf("connections %+v, want exactly one", got)
			}
			got[0].Timestamp = ""
			if got[0] != tc.want {
				t.Fatalf("connection %+v, want %+v", got[0], tc.want)
			}
		})
	}
}

// Every send whose destination was not read is egress nobody can name.
func TestRecordEBPFSendUndecodedIsUnobserved(t *testing.T) {
	for _, tc := range []struct {
		name string
		ev   *ebpf.SendEvent
	}{
		{"msg_name unread", sendEvent(ebpf.SendDestUnread, 16, nil)},
		{"no destination", sendEvent(ebpf.SendDestNone, 0, nil)},
		{"one byte of sockaddr", sendEvent(ebpf.SendDestMsgName, 1, []byte{unix.AF_INET})},
		{"a dest_src this decoder does not know", sendEvent(9, 16, sockaddrIn("192.0.2.1", 1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newEBPFPctx()
			recordEBPFSend(p, tc.ev)
			got := connsOf(p)
			if len(got) != 1 || got[0].Family != FamilyNotObservable || got[0].Address != HostNotObservable || got[0].Syscall != "sendto" {
				t.Fatalf("connections %+v, want one unobservable sendto", got)
			}
		})
	}
}

// DNS is a classification: the send is still a connection.
func TestRecordEBPFSendClassifiesDNS(t *testing.T) {
	p := newEBPFPctx()
	recordEBPFSend(p, sendEvent(ebpf.SendDestMsgName, 28, sockaddrIn6("2001:db8::53", 53)))
	recordEBPFSend(p, sendEvent(ebpf.SendDestMsgName, 16, sockaddrIn("192.0.2.9", 5353)))
	recordEBPFSend(p, sendEvent(ebpf.SendDestMsgName, 16, sockaddrIn("192.0.2.9", 54)))
	if got := connsOf(p); len(got) != 3 {
		t.Fatalf("connections %+v, want all three sends", got)
	}
	dns := dnsOf(p)
	if len(dns) != 2 || dns[0].ServerAddress != "2001:db8::53" || dns[0].ServerPort != 53 || dns[1].ServerPort != 5353 {
		t.Fatalf("DNS lookups %+v, want the two DNS-port sends only", dns)
	}
}

// A send on a socket whose connect() the trace recorded adds no second row;
// its DNS classification still counts, as the old udp_sendmsg probe's did.
func TestRecordEBPFSendOnARecordedConnectAddsNoRow(t *testing.T) {
	p := newEBPFPctx()
	connect := &ebpf.NetEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_CONNECT, Family: unix.AF_INET, FD: 3}
	copy(connect.Addr[:], sockaddrIn("127.0.0.53", 53))
	recordEBPFNet(p, connect)
	recordEBPFSend(p, sendEvent(ebpf.SendDestPeer, 0, sockaddrIn("127.0.0.53", 53)))

	got := connsOf(p)
	if len(got) != 1 || got[0].Syscall != "connect" {
		t.Fatalf("connections %+v, want only the connect", got)
	}
	if dns := dnsOf(p); len(dns) != 2 {
		t.Fatalf("DNS lookups %+v, want the connect heuristic's and the send's", dns)
	}

	// The same destination named by msg_name is a different socket that
	// connect() never saw, so it is recorded.
	recordEBPFSend(p, sendEvent(ebpf.SendDestMsgName, 16, sockaddrIn("127.0.0.53", 53)))
	if got := connsOf(p); len(got) != 2 || got[1].Syscall != "sendto" {
		t.Fatalf("connections %+v, want the connect and the unconnected send", got)
	}
}

// One process's connect() does not hide another process's send to the same
// endpoint: the send is that process's egress (Codex on #14831).
func TestRecordEBPFSendOnAnotherProcessesConnectIsRecorded(t *testing.T) {
	p := newEBPFPctx()
	connect := &ebpf.NetEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_CONNECT, Family: unix.AF_INET, FD: 3}
	copy(connect.Addr[:], sockaddrIn("192.0.2.9", 443))
	recordEBPFNet(p, connect)
	send := sendEvent(ebpf.SendDestPeer, 0, sockaddrIn("192.0.2.9", 443))
	send.PID, send.TGID = 8, 8
	recordEBPFSend(p, send)

	other := p.processes[8]
	if other == nil || other.Network == nil || len(other.Network.Connections) != 1 || other.Network.Connections[0].Syscall != "sendto" {
		t.Fatalf("process 8's send to the endpoint process 7 connected to was not recorded: %+v", other)
	}
	if got := connsOf(p); len(got) != 1 || got[0].Syscall != "connect" {
		t.Fatalf("process 7's connections %+v, want only its connect", got)
	}
}

func TestRecordEBPFSendRecordsADestinationOncePerProcess(t *testing.T) {
	p := newEBPFPctx()
	for range 3 {
		recordEBPFSend(p, sendEvent(ebpf.SendDestMsgName, 16, sockaddrIn("192.0.2.53", 53)))
	}
	if got := connsOf(p); len(got) != 1 {
		t.Fatalf("connections %+v, want one row for three sends to one destination", got)
	}
	if dns := dnsOf(p); len(dns) != 3 {
		t.Fatalf("DNS lookups %+v, want one per query", dns)
	}
}

// A send probe that did not attach leaves the trace blind to every datagram
// send, and the trace says so on its root.
func TestSendHookMissingIsUnobservedEgress(t *testing.T) {
	p := newEBPFPctx()
	p.parentPid = 7
	recordSendHookMissing(p)
	got := connsOf(p)
	if len(got) != 1 || got[0].Family != FamilyNotObservable || got[0].Syscall != "sendto" {
		t.Fatalf("connections %+v, want one unobservable sendto on the root", got)
	}
}
