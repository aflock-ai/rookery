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
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// #14821: every datagram, raw and packet send the tracee makes must reach
// Network.Connections, where cilock's egress filter counts it. Before the fix
// the eBPF backend hooked udp_sendmsg and kept only IPv4 sends to port 53 or
// 5353, and even those went to DNSLookups alone, so a build could send UDP
// to any other port, any IPv6 UDP, or any raw or packet frame, and still be
// signed "no external network egress observed".
//
// One tracee, one mode per path. A mode the kernel refuses (no IPv6, no
// CAP_NET_RAW for the tracee) exits 77 and the test skips rather than passing
// on a send that never happened.
const sendEgressCSource = `
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int skip(const char *what) {
    if (errno == EPERM || errno == EACCES || errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT) {
        fprintf(stderr, "SKIP %s: %s\n", what, strerror(errno));
        return 77;
    }
    perror(what);
    return 1;
}

static struct sockaddr_in v4(const char *ip, int port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static struct sockaddr_in6 v6(const char *ip, int port) {
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof(a));
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    return a;
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <mode>\n", argv[0]); return 2; }
    const char *m = argv[1];
    char payload[] = "cilock-14821";

    if (!strcmp(m, "v4-unconnected") || !strcmp(m, "v4-dns") || !strcmp(m, "v4-short-addr")) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        struct sockaddr_in a = !strcmp(m, "v4-dns") ? v4("192.0.2.53", 53) : v4("192.0.2.1", 9999);
        // v4-short-addr hands the kernel one byte of sockaddr: the send is
        // refused, but only after the socket layer has seen it, and a
        // destination nobody can read must still be counted.
        socklen_t len = !strcmp(m, "v4-short-addr") ? 1 : sizeof(a);
        sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&a, len);
        return 0;
    }
    if (!strcmp(m, "v4-connected")) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        struct sockaddr_in a = v4("127.0.0.1", 9998);
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("connect"); return 1; }
        send(fd, payload, sizeof(payload), 0);
        return 0;
    }
    if (!strcmp(m, "v6-unconnected") || !strcmp(m, "v6-dns")) {
        int fd = socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        // ::1, not a global address: the record must not depend on the host
        // having an IPv6 route, and loopback egress counts all the same.
        struct sockaddr_in6 a = !strcmp(m, "v6-dns") ? v6("::1", 53) : v6("::1", 9997);
        sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&a, sizeof(a));
        return 0;
    }
    if (!strcmp(m, "v6-connected")) {
        int fd = socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        struct sockaddr_in6 a = v6("::1", 9996);
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("connect"); return 1; }
        send(fd, payload, sizeof(payload), 0);
        return 0;
    }
    if (!strcmp(m, "raw")) {
        int fd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        if (fd < 0) return skip("socket(SOCK_RAW)");
        struct sockaddr_in a = v4("192.0.2.2", 0);
        unsigned char udp[8 + sizeof(payload)];
        memset(udp, 0, sizeof(udp));
        udp[0] = 0x30; udp[1] = 0x39;  // sport 12345
        udp[2] = 0x1f; udp[3] = 0x90;  // dport 8080
        udp[5] = sizeof(udp);
        memcpy(udp + 8, payload, sizeof(payload));
        // The attempt is the egress the trace records; whether the packet
        // leaves (an offline host has no route to 192.0.2.0/24) is not
        // asserted, as for every other unconnected v4 case.
        if (sendto(fd, udp, sizeof(udp), 0, (struct sockaddr *)&a, sizeof(a)) < 0) perror("sendto(SOCK_RAW), attempt recorded");
        return 0;
    }
    if (!strcmp(m, "packet")) {
        int fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
        if (fd < 0) return skip("socket(AF_PACKET)");
        struct sockaddr_ll a;
        memset(&a, 0, sizeof(a));
        a.sll_family = AF_PACKET;
        a.sll_protocol = htons(ETH_P_IP);
        a.sll_ifindex = if_nametoindex("lo");
        a.sll_halen = 6;
        if (sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&a, sizeof(a)) < 0) return skip("sendto(AF_PACKET)");
        return 0;
    }
    if (!strcmp(m, "sendmmsg")) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        struct sockaddr_in a = v4("192.0.2.3", 7001), b = v4("192.0.2.4", 7002);
        struct iovec iov = { payload, sizeof(payload) };
        struct mmsghdr msgs[2];
        memset(msgs, 0, sizeof(msgs));
        msgs[0].msg_hdr.msg_name = &a; msgs[0].msg_hdr.msg_namelen = sizeof(a);
        msgs[0].msg_hdr.msg_iov = &iov; msgs[0].msg_hdr.msg_iovlen = 1;
        msgs[1].msg_hdr.msg_name = &b; msgs[1].msg_hdr.msg_namelen = sizeof(b);
        msgs[1].msg_hdr.msg_iov = &iov; msgs[1].msg_hdr.msg_iovlen = 1;
        // As for raw: the attempt is recorded, delivery is not asserted.
        if (sendmmsg(fd, msgs, 2, 0) != 2) perror("sendmmsg, attempt recorded");
        return 0;
    }
    if (!strcmp(m, "v4-sendmsg") || !strcmp(m, "v4-dns-sendmsg") || !strcmp(m, "v6-sendmsg")) {
        int six = !strcmp(m, "v6-sendmsg");
        int fd = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        struct sockaddr_in a = !strcmp(m, "v4-dns-sendmsg") ? v4("192.0.2.54", 53) : v4("192.0.2.5", 7003);
        struct sockaddr_in6 b = v6("::1", 9995);
        struct iovec iov = { payload, sizeof(payload) };
        struct msghdr h;
        memset(&h, 0, sizeof(h));
        h.msg_name = six ? (void *)&b : (void *)&a;
        h.msg_namelen = six ? sizeof(b) : sizeof(a);
        h.msg_iov = &iov; h.msg_iovlen = 1;
        sendmsg(fd, &h, 0);
        return 0;
    }
    if (!strcmp(m, "v6-sendmmsg")) {
        int fd = socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        struct sockaddr_in6 a = v6("::1", 9994), b = v6("::1", 9993);
        struct iovec iov = { payload, sizeof(payload) };
        struct mmsghdr msgs[2];
        memset(msgs, 0, sizeof(msgs));
        msgs[0].msg_hdr.msg_name = &a; msgs[0].msg_hdr.msg_namelen = sizeof(a);
        msgs[0].msg_hdr.msg_iov = &iov; msgs[0].msg_hdr.msg_iovlen = 1;
        msgs[1].msg_hdr.msg_name = &b; msgs[1].msg_hdr.msg_namelen = sizeof(b);
        msgs[1].msg_hdr.msg_iov = &iov; msgs[1].msg_hdr.msg_iovlen = 1;
        if (sendmmsg(fd, msgs, 2, 0) != 2) { perror("sendmmsg"); return 1; }
        return 0;
    }
    // Destinations a tracer cannot read: a pointer into nothing as the
    // sockaddr, as the msghdr, as msg_name, and as the mmsghdr vector. The
    // kernel refuses each with EFAULT, but a tracer stopped at syscall entry
    // cannot tell that refusal from a send it failed to read, so each must be
    // counted as unobservable egress.
    if (!strcmp(m, "sendto-bad-addr") || !strcmp(m, "sendmsg-bad-hdr") ||
        !strcmp(m, "sendmsg-bad-name") || !strcmp(m, "sendmmsg-bad-vec")) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return skip("socket");
        void *bad = (void *)(unsigned long)8;
        struct iovec iov = { payload, sizeof(payload) };
        struct msghdr h;
        memset(&h, 0, sizeof(h));
        h.msg_name = bad; h.msg_namelen = sizeof(struct sockaddr_in);
        h.msg_iov = &iov; h.msg_iovlen = 1;
        if (!strcmp(m, "sendto-bad-addr")) sendto(fd, payload, sizeof(payload), 0, bad, sizeof(struct sockaddr_in));
        if (!strcmp(m, "sendmsg-bad-hdr")) sendmsg(fd, bad, 0);
        if (!strcmp(m, "sendmsg-bad-name")) sendmsg(fd, &h, 0);
        if (!strcmp(m, "sendmmsg-bad-vec")) sendmmsg(fd, bad, 2, 0);
        return 0;
    }
    if (!strcmp(m, "local")) {
        // Local IPC only: a datagram socketpair, an unconnected AF_UNIX send
        // to an abstract name, and a netlink request. None of it is egress.
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) { perror("socketpair"); return 1; }
        send(sv[0], payload, sizeof(payload), 0);
        int u = socket(AF_UNIX, SOCK_DGRAM, 0);
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        memcpy(un.sun_path + 1, "cilock-14821", 12);
        sendto(u, payload, sizeof(payload), 0, (struct sockaddr *)&un, sizeof(sa_family_t) + 13);
        int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        if (nl < 0) { perror("socket(AF_NETLINK)"); return 1; }
        struct { struct nlmsghdr h; struct rtgenmsg g; } req;
        memset(&req, 0, sizeof(req));
        req.h.nlmsg_len = sizeof(req);
        req.h.nlmsg_type = RTM_GETLINK;
        req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.g.rtgen_family = AF_UNSPEC;
        struct sockaddr_nl kernel;
        memset(&kernel, 0, sizeof(kernel));
        kernel.nl_family = AF_NETLINK;
        if (sendto(nl, &req, sizeof(req), 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0) { perror("sendto(netlink)"); return 1; }
        return 0;
    }
    fprintf(stderr, "unknown mode %s\n", m);
    return 2;
}
`

// sendEgressCase is one path: the destination the tracee sends to, and the
// operations that may legitimately record it. A connected send is already
// recorded by its connect(), so either name satisfies it; an unconnected one
// has no connect() and must be recorded as the send itself.
type sendEgressCase struct {
	mode     string
	family   string
	address  string
	anyAddr  bool // match any address: the backends render a packet socket's sockaddr_ll differently
	port     int
	syscalls []string
	dns      bool // the destination is also a DNS server, so DNSLookups must name it
}

// runSendEgressTracee runs the tracee in one mode under the eBPF backend and
// returns its processes, or skips when the kernel refused the send.
func runSendEgressTracee(t *testing.T, mode string) []ProcessInfo {
	t.Helper()
	return runSendEgressTraceeUnder(t, "ebpf", mode)
}

// runSendEgressTraceeUnder is runSendEgressTracee under the named backend,
// "ebpf" or "ptrace".
func runSendEgressTraceeUnder(t *testing.T, backend, mode string) []ProcessInfo {
	t.Helper()
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, backend)
	if backend == "ebpf" {
		skipIfNoEBPFCaps(t)
	}

	dir := t.TempDir()
	bin := compileC(t, dir, "send_egress", sendEgressCSource)
	run := runUnderEBPFRun(t, []string{bin, mode})
	if run.ExitCode == 77 {
		t.Skipf("the kernel refused the %s send to the tracee; nothing was sent, so nothing can be asserted", mode)
	}
	if run.Stderr != "" {
		t.Logf("tracee %s stderr: %s", mode, run.Stderr)
	}
	if run.ExitCode != 0 {
		t.Fatalf("tracee %s exited %d", mode, run.ExitCode)
	}
	return run.Processes
}

func assertSendEgress(t *testing.T, procs []ProcessInfo, tc sendEgressCase) {
	t.Helper()
	if c := findSendEgress(procs, tc); c == nil {
		t.Errorf("%s: no connection %s %q port %d via %v in the trace; the send is egress the attestation does not record.\nconnections:\n%s",
			tc.mode, tc.family, tc.address, tc.port, tc.syscalls, summarizeConnections(procs))
	}
	if tc.dns && !hasDNSLookup(procs, tc.address, tc.port) {
		t.Errorf("%s: DNS server %s:%d missing from DNSLookups; DNS is a classification of the send and must survive it.\nconnections:\n%s",
			tc.mode, tc.address, tc.port, summarizeConnections(procs))
	}
}

func runSendEgressCase(t *testing.T, tc sendEgressCase) {
	t.Helper()
	assertSendEgress(t, runSendEgressTracee(t, tc.mode), tc)
}

func findSendEgress(procs []ProcessInfo, tc sendEgressCase) *NetworkConnection {
	for _, p := range procs {
		if p.Network == nil {
			continue
		}
		for i := range p.Network.Connections {
			c := &p.Network.Connections[i]
			if c.Family != tc.family || (!tc.anyAddr && c.Address != tc.address) || c.Port != tc.port {
				continue
			}
			for _, s := range tc.syscalls {
				if c.Syscall == s {
					return c
				}
			}
		}
	}
	return nil
}

func hasDNSLookup(procs []ProcessInfo, addr string, port int) bool {
	for _, p := range procs {
		if p.Network == nil {
			continue
		}
		for _, d := range p.Network.DNSLookups {
			if d.ServerAddress == addr && d.ServerPort == port {
				return true
			}
		}
	}
	return false
}

func summarizeConnections(procs []ProcessInfo) string {
	var b strings.Builder
	for _, p := range procs {
		if p.Network == nil {
			continue
		}
		for _, c := range p.Network.Connections {
			fmt.Fprintf(&b, "  pid=%d %s %s %s port=%d\n", p.ProcessID, c.Syscall, c.Family, c.Address, c.Port)
		}
		for _, d := range p.Network.DNSLookups {
			fmt.Fprintf(&b, "  pid=%d dns %s:%d\n", p.ProcessID, d.ServerAddress, d.ServerPort)
		}
	}
	return b.String()
}

// (1) An unconnected sendto to a port that is not DNS.
func TestEBPFSendEgress_UDPUnconnectedNonDNS(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v4-unconnected", family: FamilyIPv4, address: "192.0.2.1", port: 9999, syscalls: []string{"sendto"}})
}

// (2) A connected UDP socket to a port that is not DNS. connect() records it
// on main already; this pins that the send path does not lose it.
func TestEBPFSendEgress_UDPConnectedNonDNS(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v4-connected", family: FamilyIPv4, address: "127.0.0.1", port: 9998, syscalls: []string{"connect", "sendto"}})
}

// (3) IPv4 DNS by unconnected sendto: a connection, not only a DNSLookup.
func TestEBPFSendEgress_IPv4DNS(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v4-dns", family: FamilyIPv4, address: "192.0.2.53", port: 53, syscalls: []string{"sendto"}, dns: true})
}

// (4) IPv6 DNS, and IPv6 UDP unconnected and connected.
func TestEBPFSendEgress_IPv6DNS(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v6-dns", family: FamilyIPv6, address: "::1", port: 53, syscalls: []string{"sendto"}, dns: true})
}

func TestEBPFSendEgress_IPv6UDPUnconnected(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v6-unconnected", family: FamilyIPv6, address: "::1", port: 9997, syscalls: []string{"sendto"}})
}

func TestEBPFSendEgress_IPv6UDPConnected(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v6-connected", family: FamilyIPv6, address: "::1", port: 9996, syscalls: []string{"connect", "sendto"}})
}

// (5) A raw IP socket and a packet socket, each sending without connect().
func TestEBPFSendEgress_RawSocketSendto(t *testing.T) {
	keepBuildPrivileged(t) // a raw socket needs CAP_NET_RAW
	runSendEgressCase(t, sendEgressCase{mode: "raw", family: FamilyIPv4, address: "192.0.2.2", port: 0, syscalls: []string{"sendto"}})
}

func TestEBPFSendEgress_PacketSocketSendto(t *testing.T) {
	keepBuildPrivileged(t) // a packet socket needs CAP_NET_RAW
	runSendEgressCase(t, sendEgressCase{mode: "packet", family: socketFamilyName(unix.AF_PACKET), address: "", port: 0, syscalls: []string{"sendto"}})
}

// (6) sendmmsg: both destinations of one call.
func TestEBPFSendEgress_Sendmmsg(t *testing.T) {
	procs := runSendEgressTracee(t, "sendmmsg")
	assertSendEgress(t, procs, sendEgressCase{mode: "sendmmsg", family: FamilyIPv4, address: "192.0.2.3", port: 7001, syscalls: []string{"sendto"}})
	assertSendEgress(t, procs, sendEgressCase{mode: "sendmmsg", family: FamilyIPv4, address: "192.0.2.4", port: 7002, syscalls: []string{"sendto"}})
}

// (7) A send whose destination the tracer cannot decode is unobservable
// egress, never no egress.
func TestEBPFSendEgress_UndecodableDestinationIsUnobserved(t *testing.T) {
	runSendEgressCase(t, sendEgressCase{mode: "v4-short-addr", family: FamilyNotObservable, address: HostNotObservable, port: 0, syscalls: []string{"sendto"}})
}

// Local IPC is not egress: an AF_UNIX datagram (connected or named) and a
// netlink request add no send record, so a build that only talks to its own
// kernel and local sockets keeps its no-egress observation.
func TestEBPFSendEgress_LocalIPCIsNotEgress(t *testing.T) {
	procs := runSendEgressTracee(t, "local")
	for _, p := range procs {
		if p.Network == nil {
			continue
		}
		for _, c := range p.Network.Connections {
			if c.Syscall == "sendto" {
				t.Errorf("local IPC recorded as a send: %+v\nconnections:\n%s", c, summarizeConnections(procs))
			}
		}
	}
}
