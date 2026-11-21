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
	"bufio"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// #15457: under ptrace a send that names no destination was left to the
// connect() that connected the socket. When another process sends on that
// socket (a child that inherited the fd, or one that received it over
// SCM_RIGHTS), the egress landed on the connecting process's record and
// never on the sender's.
const connectedSendForkCSource = `
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static char payload[] = "cilock-15457";

static int connected(int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("connect"); return -1; }
    return fd;
}

// The thread drops out of the leader's descriptor table and puts the socket
// connected to :9985 at the number the leader holds :9989 under.
static int fdA, fdB;
static void *unshared(void *arg) {
    (void)arg;
    if (unshare(CLONE_FILES) < 0) { perror("unshare"); return (void *)1; }
    if (dup2(fdB, fdA) < 0) { perror("dup2"); return (void *)1; }
    send(fdA, payload, sizeof(payload), 0);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <mode>\n", argv[0]); return 2; }
    const char *m = argv[1];

    int fd = connected(9989);
    if (fd < 0) return 1;
    fdA = fd;
    if (!strcmp(m, "thread-unshared")) {
        fdB = connected(9985);
        if (fdB < 0) return 1;
    }

    pid_t c = fork();
    if (c < 0) { perror("fork"); return 1; }
    if (c == 0) {
        struct iovec iov = { payload, sizeof(payload) };
        if (!strcmp(m, "send")) {
            send(fd, payload, sizeof(payload), 0);
        } else if (!strcmp(m, "sendto-zero-len")) {
            // A non-NULL dest_addr with a zero addrlen names no destination.
            struct sockaddr_in z;
            memset(&z, 0, sizeof(z));
            sendto(fd, payload, sizeof(payload), 0, (struct sockaddr *)&z, 0);
        } else if (!strcmp(m, "thread-unshared")) {
            pthread_t th;
            void *rc = NULL;
            if (pthread_create(&th, NULL, unshared, NULL) != 0) _exit(1);
            pthread_join(th, &rc);
            _exit(rc == NULL ? 0 : 1);
        } else if (!strcmp(m, "sendmsg")) {
            struct msghdr h;
            memset(&h, 0, sizeof(h));
            h.msg_iov = &iov;
            h.msg_iovlen = 1;
            sendmsg(fd, &h, 0);
        } else if (!strcmp(m, "sendmmsg")) {
            struct mmsghdr v[2];
            memset(v, 0, sizeof(v));
            v[0].msg_hdr.msg_iov = &iov;
            v[0].msg_hdr.msg_iovlen = 1;
            v[1].msg_hdr.msg_iov = &iov;
            v[1].msg_hdr.msg_iovlen = 1;
            sendmmsg(fd, v, 2, 0);
        } else {
            _exit(2);
        }
        _exit(0);
    }
    int st;
    if (waitpid(c, &st, 0) < 0) { perror("waitpid"); return 1; }
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : 1;
}
`

// The child's send on the inherited socket is recorded on the child's
// record, once per destination; the parent, which only connected, carries
// its connect() row and no send row.
func TestPtraceConnectedSend_InheritedSocketIsTheSendersEgress(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	for _, mode := range []string{"send", "sendto-zero-len", "sendmsg", "sendmmsg"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, "ptrace")
			bin := compileCWithFlags(t, t.TempDir(), "connected_send_fork", connectedSendForkCSource, []string{"-pthread"})
			run := runUnderEBPFRun(t, []string{bin, mode})
			if run.ExitCode != 0 {
				t.Fatalf("tracee %s exited %d: %s", mode, run.ExitCode, run.Stderr)
			}
			procs := run.Processes
			const addr, port = "127.0.0.1", 9989

			var connector *ProcessInfo
			for i := range procs {
				if countConns(&procs[i], "connect", addr, port) > 0 {
					connector = &procs[i]
				}
			}
			if connector == nil {
				t.Fatalf("no connect() to %s:%d recorded:\n%s", addr, port, summarizeConnections(procs))
			}
			if n := countConns(connector, sendSyscall, addr, port); n != 0 {
				t.Errorf("the connecting process never sent, yet carries %d send rows:\n%s", n, summarizeConnections(procs))
			}
			sent := 0
			for i := range procs {
				if procs[i].ProcessID == connector.ProcessID {
					continue
				}
				n := countConns(&procs[i], sendSyscall, addr, port)
				if n > 1 {
					t.Errorf("pid %d: %d send rows for one destination, want 1:\n%s", procs[i].ProcessID, n, summarizeConnections(procs))
				}
				sent += n
			}
			if sent == 0 {
				t.Errorf("the child's %s on the inherited socket is not on any record but the connector's; the sender's egress is misattributed:\n%s", mode, summarizeConnections(procs))
			}
		})
	}
}

// A thread that unshared its descriptor table holds another socket at the
// number its leader's table maps to the connected one. Its send goes to that
// other socket's peer, so the leader's peer must never be recorded for it: on
// a kernel without PIDFD_THREAD the leader's table may only be read when kcmp
// proves the thread shares it.
func TestPtraceConnectedSend_UnsharedThreadTableIsNotTheLeaders(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ptrace")
	bin := compileCWithFlags(t, t.TempDir(), "connected_send_fork", connectedSendForkCSource, []string{"-pthread"})
	run := runUnderEBPFRun(t, []string{bin, "thread-unshared"})
	if run.ExitCode != 0 {
		t.Fatalf("tracee exited %d: %s", run.ExitCode, run.Stderr)
	}
	procs := run.Processes
	var connector *ProcessInfo
	for i := range procs {
		if countConns(&procs[i], "connect", "127.0.0.1", 9989) > 0 {
			connector = &procs[i]
		}
	}
	if connector == nil {
		t.Fatalf("no connect() to 127.0.0.1:9989 recorded:\n%s", summarizeConnections(procs))
	}
	sentB := 0
	for i := range procs {
		if procs[i].ProcessID == connector.ProcessID {
			continue
		}
		if n := countConns(&procs[i], sendSyscall, "127.0.0.1", 9989); n != 0 {
			t.Errorf("pid %d: the leader's peer :9989 was recorded for a thread whose own table sent to :9985:\n%s", procs[i].ProcessID, summarizeConnections(procs))
		}
		sentB += countConns(&procs[i], sendSyscall, "127.0.0.1", 9985)
	}
	// With PIDFD_THREAD the thread's own table is read, so its real peer
	// must be there; without it the peer is unresolved and nothing is added.
	if fd, err := unix.PidfdOpen(os.Getpid(), pidfdThread); err == nil {
		_ = unix.Close(fd)
		if sentB == 0 {
			t.Errorf("PIDFD_THREAD is available, yet the thread's send to :9985 is not on the child's record:\n%s", summarizeConnections(procs))
		}
	}
}

// A process that sends on the socket it connected keeps exactly its
// connect() row: resolving the peer must not add a second label for it.
func TestPtraceConnectedSend_OwnConnectIsTheOnlyRow(t *testing.T) {
	procs := runSendEgressTraceeUnder(t, "ptrace", "v4-connected")
	for i := range procs {
		if n := countConns(&procs[i], sendSyscall, "127.0.0.1", 9998); n != 0 {
			t.Errorf("pid %d: a send on its own connected socket added %d send rows beside its connect():\n%s", procs[i].ProcessID, n, summarizeConnections(procs))
		}
	}
}

// The same rules against this process's own descriptors, so they hold on a
// host where the e2e tracee cannot run.
func TestPtraceConnectedSend_PeerResolution(t *testing.T) {
	pid := os.Getpid()
	connected := func(t *testing.T, port int) int {
		t.Helper()
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Fatalf("connect: %v", err)
		}
		return fd
	}

	t.Run("inherited peer recorded once", func(t *testing.T) {
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		fd := connected(t, 9988)
		p.handleSendto(pid, fd, 0, 0)
		p.handleSendto(pid, fd, 0, 0)
		// A non-NULL dest_addr with a zero addrlen (high bits ignored, as
		// the kernel reads an int) names no destination either.
		var z unix.RawSockaddrInet4
		zeroLow := ^uintptr(0) &^ math.MaxUint32
		p.handleSendto(pid, fd, uintptr(unsafe.Pointer(&z)), zeroLow)
		runtime.KeepAlive(&z)
		rec := p.getProcInfo(pid)
		if n := countConns(rec, sendSyscall, "127.0.0.1", 9988); n != 1 {
			t.Fatalf("send rows = %d, want 1:\n%s", n, summarizeConnections([]ProcessInfo{*rec}))
		}
		for _, c := range rec.Network.Connections {
			if c.FD != fd || c.Family != FamilyIPv4 {
				t.Errorf("row %+v, want fd %d family %s", c, fd, FamilyIPv4)
			}
		}
	})

	// The /proc path is what a container that refuses pidfd_getfd (Docker's
	// default seccomp profile without CAP_SYS_PTRACE) is left with. Every
	// subtest from here runs once with the copy as this host allows it and
	// once with it refused, so the /proc path runs on every host.
	for _, mode := range []string{"pidfd", "proc"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "proc" {
				refuseSocketCopy(t)
			} else {
				requireSocketCopy(t)
			}
			peerResolutionCases(t, mode, pid, connected)
		})
	}

	t.Run("proc names an IPv6 peer", func(t *testing.T) {
		v6, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Skipf("no IPv6 socket here: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(v6) })
		if err := unix.Connect(v6, &unix.SockaddrInet6{Port: 9983, Addr: [16]byte{15: 1}}); err != nil {
			t.Skipf("no IPv6 loopback here: %v", err)
		}
		conn, res := peerFromProc(pid, v6)
		if res != peerIP || conn.Family != FamilyIPv6 || conn.Address != "::1" || conn.Port != 9983 || conn.FD != v6 {
			t.Fatalf("peerFromProc(v6) = %+v, %v; want %s ::1:9983 fd %d", conn, res, FamilyIPv6, v6)
		}
	})

	// An AF_PACKET send writes raw frames to a NIC: off-host egress no IP
	// table lists. Under either path it must be recorded, never classed as
	// a local socket that sends nowhere.
	for _, mode := range []string{"pidfd", "proc"} {
		t.Run(mode+" records a packet socket send as egress", func(t *testing.T) {
			if mode == "proc" {
				refuseSocketCopy(t)
			} else {
				requireSocketCopy(t)
			}
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, 0)
			if err != nil {
				t.Skipf("no AF_PACKET socket here (needs CAP_NET_RAW): %v", err)
			}
			t.Cleanup(func() { _ = unix.Close(fd) })
			p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
			p.handleSendto(pid, fd, 0, 0)
			rec := p.getProcInfo(pid)
			if n := countConns(rec, sendSyscall, HostNotObservable, 0); n != 1 {
				t.Fatalf("packet socket send rows = %d, want 1 unobservable row; a packet send is not local:\n%s", n, summarizeConnections([]ProcessInfo{*rec}))
			}
		})
	}

	t.Run("proc records a socket no table lists as unobservable", func(t *testing.T) {
		refuseSocketCopy(t)
		// AF_ALG is in none of the tables peerFromProc reads, so where it
		// sends is unknown: the send is egress nobody could name, never
		// no egress and never a guessed peer.
		fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
		if err != nil {
			t.Skipf("no AF_ALG socket here: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		p.handleSendto(pid, fd, 0, 0)
		rec := p.getProcInfo(pid)
		if n := countConns(rec, sendSyscall, HostNotObservable, 0); n != 1 {
			t.Fatalf("unobservable send rows = %d, want 1:\n%s", n, summarizeConnections([]ProcessInfo{*rec}))
		}
	})
}

// The classifiers on their own, with synthetic input, so the rule that a
// packet socket is never local holds on a host where no AF_PACKET socket can
// be opened (no CAP_NET_RAW: CI, and most workers).
func TestPtraceConnectedSend_PacketIsNeverLocal(t *testing.T) {
	t.Run("sockaddr", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sa   unix.Sockaddr
			want peerResult
		}{
			{"packet", &unix.SockaddrLinklayer{Protocol: 0x0800, Ifindex: 2}, peerUnknown},
			{"unix", &unix.SockaddrUnix{Name: "/run/x.sock"}, peerNone},
			{"netlink", &unix.SockaddrNetlink{Family: unix.AF_NETLINK}, peerNone},
			{"vsock", &unix.SockaddrVM{CID: 2, Port: 1}, peerUnknown},
			{"ipv4", &unix.SockaddrInet4{Port: 53, Addr: [4]byte{192, 0, 2, 1}}, peerIP},
		} {
			if _, got := peerFromSockaddr(tc.sa, 3); got != tc.want {
				t.Errorf("%s: peerFromSockaddr = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("proc tables", func(t *testing.T) {
		const inode = "424242"
		tables := map[string]string{
			// /proc/net/packet: sk RefCnt Type Proto Iface R Rmem User Inode
			"packet": "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n" +
				"0000000000000000 3      2    0800   2     1 0      0      " + inode + "\n",
		}
		read := func(name string) ([]byte, error) {
			if v, ok := tables[name]; ok {
				return []byte(v), nil
			}
			return []byte("header\n"), nil
		}
		if _, got := peerFromTables(read, inode, 3); got != peerUnknown {
			t.Errorf("a socket listed only in /proc/net/packet = %v, want peerUnknown (egress nobody could name), never local", got)
		}

		tables = map[string]string{
			// /proc/net/unix: Num RefCount Protocol Flags Type St Inode Path
			"unix": "Num       RefCount Protocol Flags    Type St Inode Path\n" +
				"0000000000000000: 00000002 00000000 00000000 0002 01 " + inode + "\n",
		}
		if _, got := peerFromTables(read, inode, 3); got != peerNone {
			t.Errorf("a socket in /proc/net/unix = %v, want peerNone", got)
		}
	})
}

// A /proc/net table read in pages can drop a row at a page seam when another
// socket closes between two reads. The socket is still there; reading again
// finds it. A socket in no table on every read stays unknown.
func TestPtraceConnectedSend_ProcTableMissedRowIsReadAgain(t *testing.T) {
	const inode = "434343"
	udp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   1: 0100007F:A000 0100007F:270F 01 00000000:00000000 00:00000000 00000000  1000        0 " + inode + "\n"
	udpReads := 0
	read := func(name string) ([]byte, error) {
		if name == "udp" {
			udpReads++
			if udpReads == 1 {
				return []byte("header\n"), nil // the row fell in a page seam
			}
			return []byte(udp), nil
		}
		return []byte("header\n"), nil
	}
	conn, res := peerFromTablesRereading(read, inode, 3)
	if res != peerIP || conn.Address != "127.0.0.1" || conn.Port != 9999 {
		t.Fatalf("after one missed read: %+v, %v; want 127.0.0.1:9999 peerIP", conn, res)
	}

	reads := 0
	absent := func(string) ([]byte, error) { reads++; return []byte("header\n"), nil }
	if _, res := peerFromTablesRereading(absent, inode, 3); res != peerUnknown {
		t.Fatalf("a socket in no table = %v, want peerUnknown", res)
	}
	if want := procTableReads * len(procSockTables); reads != want {
		t.Errorf("read %d tables for a socket in none, want %d (%d passes)", reads, want, procTableReads)
	}
}

// requireSocketCopy skips the "pidfd" mode where the host refuses
// pidfd_getfd (Docker's default seccomp profile without CAP_SYS_PTRACE):
// there every send would take the /proc path, which the "proc" mode already
// pins, and that mode's expectations are not the copy's.
func requireSocketCopy(t *testing.T) {
	t.Helper()
	pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd_open refused here (%v); the proc mode covers this host", err)
	}
	defer func() { _ = unix.Close(pidfd) }()
	probe, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer func() { _ = unix.Close(probe) }()
	copied, err := pidfdGetfd(pidfd, probe, 0)
	if err != nil {
		t.Skipf("pidfd_getfd refused here (%v); the proc mode covers this host", err)
	}
	_ = unix.Close(copied)
}

// refuseSocketCopy makes pidfd_getfd fail for the rest of t, as Docker's
// default seccomp profile does without CAP_SYS_PTRACE.
func refuseSocketCopy(t *testing.T) {
	t.Helper()
	orig := pidfdGetfd
	pidfdGetfd = func(int, int, int) (int, error) { return -1, unix.EPERM }
	t.Cleanup(func() { pidfdGetfd = orig })
}

// peerResolutionCases are the recording rules for a send that names no
// destination, against this process's own descriptors.
func peerResolutionCases(t *testing.T, mode string, pid int, connected func(*testing.T, int) int) {
	t.Run("inherited peer recorded once", func(t *testing.T) {
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		fd := connected(t, 9988)
		p.handleSendto(pid, fd, 0, 0)
		p.handleSendto(pid, fd, 0, 0)
		// A non-NULL dest_addr with a zero addrlen (high bits ignored, as
		// the kernel reads an int) names no destination either.
		var z unix.RawSockaddrInet4
		zeroLow := ^uintptr(0) &^ math.MaxUint32
		p.handleSendto(pid, fd, uintptr(unsafe.Pointer(&z)), zeroLow)
		runtime.KeepAlive(&z)
		rec := p.getProcInfo(pid)
		if n := countConns(rec, sendSyscall, "127.0.0.1", 9988); n != 1 {
			t.Fatalf("send rows = %d, want 1:\n%s", n, summarizeConnections([]ProcessInfo{*rec}))
		}
		for _, c := range rec.Network.Connections {
			if c.FD != fd || c.Family != FamilyIPv4 {
				t.Errorf("row %+v, want fd %d family %s", c, fd, FamilyIPv4)
			}
		}
	})

	t.Run("own connect is the record", func(t *testing.T) {
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		fd := connected(t, 9987)
		rec := p.getProcInfo(pid)
		p.noteConnectDest(rec, &NetworkConnection{Family: FamilyIPv4, Address: "127.0.0.1", Port: 9987})
		p.handleSendto(pid, fd, 0, 0)
		if rec.Network != nil && len(rec.Network.Connections) != 0 {
			t.Errorf("a send on this process's own connected socket added rows:\n%s", summarizeConnections([]ProcessInfo{*rec}))
		}
	})

	t.Run("no IP peer adds no row", func(t *testing.T) {
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(udp) })
		// Bound, so the kernel lists it in /proc/net/udp with an all-zero
		// rem_address; an unbound one is in no table (see below).
		if err := unix.Bind(udp, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Fatalf("bind: %v", err)
		}
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) })
		devnull, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(devnull) })
		// Proven to send nowhere off the host, or not at all: an
		// unconnected socket, a local AF_UNIX one, a file that is no
		// socket, and a descriptor that is not open.
		p.handleSendto(pid, udp, 0, 0)
		p.handleSendto(pid, pair[0], 0, 0)
		p.handleSendto(pid, devnull, 0, 0)
		p.handleSendto(pid, 1<<20, 0, 0)
		rec := p.getProcInfo(pid)
		if rec.Network != nil && len(rec.Network.Connections) != 0 {
			t.Errorf("a socket with no IP peer added rows:\n%s", summarizeConnections([]ProcessInfo{*rec}))
		}
	})

	// An unbound, unconnected IP socket is hashed nowhere, so /proc lists it
	// in no table and cannot tell it from a family it does not read: there
	// it is unobservable, the conservative answer. getpeername proves it
	// unconnected. (A send(NULL) on it fails with EDESTADDRREQ anyway.)
	t.Run("unbound unconnected socket", func(t *testing.T) {
		p := &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
		udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatalf("socket: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(udp) })
		p.handleSendto(pid, udp, 0, 0)
		rec := p.getProcInfo(pid)
		want := 0
		if mode == "proc" {
			want = 1
		}
		if n := countConns(rec, sendSyscall, HostNotObservable, 0); n != want {
			t.Errorf("%s: unobservable rows = %d, want %d:\n%s", mode, n, want, summarizeConnections([]ProcessInfo{*rec}))
		}
	})
}

// A socket in another network namespace is listed only in that namespace's
// tables. peerFromProc must read the tracee's /proc/<pid>/net, never the
// tracer's: here the inode is absent from this process's own tables, so a
// read of the wrong namespace could not name the peer.
func TestPtraceConnectedSend_ProcReadsTheTraceesNetns(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "netns_peer", netnsPeerCSource)
	cmd := exec.Command(bin)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = cmd.Wait()
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 77 {
			t.Skipf("no unprivileged network namespace here: %s", stderr.String())
		}
		t.Fatalf("helper gave no descriptor: %v; stderr: %s", err, stderr.String())
	}
	fd, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("helper printed %q", line)
	}
	child := cmd.Process.Pid

	conn, res := peerFromProc(child, fd)
	if res != peerIP || conn.Family != FamilyIPv4 || conn.Address != "127.0.0.1" || conn.Port != 9982 {
		t.Fatalf("peerFromProc(child) = %+v, %v; want %s 127.0.0.1:9982 from the child's namespace", conn, res, FamilyIPv4)
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", child, fd))
	if err != nil {
		t.Fatal(err)
	}
	inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
	own, err := os.ReadFile("/proc/self/net/udp")
	if err != nil {
		t.Fatal(err)
	}
	if procSockRow(own, inode, 9) != nil {
		t.Fatalf("socket %s is in this process's own /proc/self/net/udp; the helper's namespace is not separate, so this test proves nothing", inode)
	}
}

const netnsPeerCSource = `
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0) { perror("unshare"); return 77; }
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof(r));
    strcpy(r.ifr_name, "lo");
    if (c < 0 || ioctl(c, SIOCGIFFLAGS, &r) < 0) { perror("SIOCGIFFLAGS"); return 77; }
    r.ifr_flags |= IFF_UP;
    if (ioctl(c, SIOCSIFFLAGS, &r) < 0) { perror("SIOCSIFFLAGS"); return 77; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(9982);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("connect"); return 1; }
    printf("%d\n", fd);
    fflush(stdout);
    char b;
    read(0, &b, 1);
    return 0;
}
`

func countConns(p *ProcessInfo, syscall, addr string, port int) int {
	if p.Network == nil {
		return 0
	}
	n := 0
	for _, c := range p.Network.Connections {
		if c.Syscall == syscall && c.Address == addr && c.Port == port {
			n++
		}
	}
	return n
}
