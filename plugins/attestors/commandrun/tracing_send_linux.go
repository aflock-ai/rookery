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
	"fmt"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// The ptrace backend's send decoders (#14848). Every send that names a
// destination is recorded under sendSyscall, the name the eBPF backend gives
// it, and a destination the tracer could not read is recorded as
// UnobservedConnection: the send happened, so it is egress nobody could
// name, never no egress. A send that names no destination (NULL, or a zero
// length, which the kernel treats as NULL) is on a connected socket, and the
// connect() that connected it is the record.

const (
	// sockaddrStorageLen is sizeof(struct sockaddr_storage): the kernel
	// clamps a longer msg_namelen to it (copy_msghdr_from_user).
	sockaddrStorageLen = 128
	// uioMaxIOV is UIO_MAXIOV: the kernel clamps sendmmsg's vlen to it.
	uioMaxIOV = 1024
)

var (
	ptrSize = int(unsafe.Sizeof(uintptr(0)))
	// msghdrNamelenOff is offsetof(struct msghdr, msg_namelen); msg_name
	// is at 0. Tracer and tracee share the native ABI.
	msghdrNamelenOff = int(unsafe.Offsetof(unix.Msghdr{}.Namelen))
	// mmsghdrLen is sizeof(struct mmsghdr): a msghdr plus a uint32
	// msg_len, padded to pointer alignment.
	mmsghdrLen = (int(unsafe.Sizeof(unix.Msghdr{})) + 4 + ptrSize - 1) &^ (ptrSize - 1)
)

// handleSendto records sendto(fd, buf, len, flags, dest_addr, addrlen).
func (p *ptraceContext) handleSendto(pid, fd int, addr, addrLen uintptr) {
	if addr == 0 {
		return
	}
	p.recordSendDest(pid, fd, addr, addrLen)
}

// handleSendmsg records sendmsg(fd, msg, flags) by its msg_name.
func (p *ptraceContext) handleSendmsg(pid, fd int, msg uintptr) {
	hdr := make([]byte, msghdrNamelenOff+4)
	if n, err := readTracee(pid, msg, hdr); err != nil || n != len(hdr) {
		log.Debugf("(tracing) sendmsg msghdr unreadable (%d bytes, %v)", n, err)
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
		return
	}
	name, nameLen := decodeMsgName(hdr)
	if name == 0 || nameLen == 0 {
		return
	}
	p.recordSendDest(pid, fd, name, nameLen)
}

// handleSendmmsg records sendmmsg(fd, msgvec, vlen, flags): every message's
// msg_name, read in one pass over the vector.
func (p *ptraceContext) handleSendmmsg(pid, fd int, vec, vlen uintptr) {
	// The kernel reads vlen as an unsigned int and clamps it to UIO_MAXIOV.
	// Clamped in that domain, a register with high bits set cannot turn
	// into a negative count that records nothing.
	count := int(min(uint32(vlen), uioMaxIOV)) //nolint:gosec // vlen's low 32 bits, as the kernel reads them
	if count == 0 {
		return
	}
	buf := make([]byte, count*mmsghdrLen)
	n, err := readTracee(pid, vec, buf)
	if err != nil {
		n = 0
	}
	read := n / mmsghdrLen
	for i := range read {
		name, nameLen := decodeMsgName(buf[i*mmsghdrLen:])
		if name == 0 || nameLen == 0 {
			continue
		}
		p.recordSendDest(pid, fd, name, nameLen)
	}
	if read < count {
		// The kernel may send the messages it can read and stop at the
		// first it cannot; the tracer cannot tell which, so the rest is
		// counted as unobservable.
		log.Debugf("(tracing) sendmmsg vector read %d of %d messages (%v)", read, count, err)
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
	}
}

// decodeMsgName reads msg_name and msg_namelen from the head of a msghdr,
// clamping the length the way the kernel does.
func decodeMsgName(hdr []byte) (uintptr, uintptr) {
	var name uintptr
	if ptrSize == 8 {
		name = uintptr(binary.LittleEndian.Uint64(hdr)) //nolint:gosec // a 64-bit pointer on a 64-bit tracer
	} else {
		name = uintptr(binary.LittleEndian.Uint32(hdr))
	}
	nameLen := uintptr(binary.LittleEndian.Uint32(hdr[msghdrNamelenOff:]))
	return name, min(nameLen, sockaddrStorageLen)
}

// recordSendDest reads one destination sockaddr and records the send to it.
func (p *ptraceContext) recordSendDest(pid, fd int, addr, addrLen uintptr) {
	conn, err := p.parseSockaddr(pid, addr, addrLen, sendSyscall)
	if err != nil {
		log.Debugf("(tracing) send destination unreadable: %v", err)
		p.recordSend(pid, UnobservedConnection(sendSyscall, fd))
		return
	}
	conn.FD = fd
	p.recordSend(pid, *conn)
}

// recordSend files one send on pid's process record, once per destination:
// a sendmmsg loop or a resolver retrying would otherwise add a row per
// datagram. A DNS destination is also a DNSLookup, recorded with its row.
func (p *ptraceContext) recordSend(pid int, conn NetworkConnection) {
	procInfo := p.getProcInfo(pid)
	p.ensureNetwork(procInfo)
	key := sendSeenKey{proc: procInfo, dest: sendDestKey(&conn)}
	if _, dup := p.sendSeen[key]; dup {
		return
	}
	if p.sendSeen == nil {
		p.sendSeen = make(map[sendSeenKey]struct{})
	}
	p.sendSeen[key] = struct{}{}
	procInfo.Network.Connections = append(procInfo.Network.Connections, conn)
	if isDNSDestination(conn) {
		procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
			ServerAddress: conn.Address,
			ServerPort:    conn.Port,
		})
	}
}

// readTracee reads len(dst) bytes at addr in pid's memory, returning how many
// it read: a read crossing into an unmapped page stops short.
func readTracee(pid int, addr uintptr, dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	local := []unix.Iovec{{Base: &dst[0], Len: getNativeUint(len(dst))}}
	remote := []unix.RemoteIovec{{Base: addr, Len: len(dst)}}
	n, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil {
		return 0, fmt.Errorf("ProcessVMReadv: %w", err)
	}
	return n, nil
}
