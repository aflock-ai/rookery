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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// A FUSE server small enough to read: a root directory holding a file, "f",
// and a directory, "d", holding "f" too, whose bytes it reads from a backing
// file it opens afresh for every FUSE OPEN, the way fuse-overlayfs opens the
// lower layer. That openat is a syscall the ptrace tracer stops, so a tracer
// that does file I/O on its own stop-handling thread, on a file this server
// serves, waits for a server that waits for it; and the server never answers
// the tracer at all (fuseServe). Spoken over /dev/fuse (protocol 7.31;
// mounted through fusermount3, or mount(2) as root).

const (
	fuseLookup   = 1
	fuseForget   = 2
	fuseGetattr  = 3
	fuseOpen     = 14
	fuseRead     = 15
	fuseRelease  = 18
	fuseGetxattr = 22
	fuseAccess   = 34
	fuseFlush    = 25
	fuseInit     = 26
	fuseDestroy  = 38

	fuseRootID = 1
	fuseFileID = 2
	fuseDirID  = 3 // d, a directory holding f too: a path nested under the mount
)

// fuseMount mounts a FUSE file system at dir and returns its /dev/fuse
// descriptor: with mount(2) as root (the kernel matrix's guests carry no
// fusermount3), else through fusermount3, which hands it back over a socket.
// This process's reaper unmounts it if the process ends first.
func fuseMount(dir string) (int, error) {
	if err := reapOnExit(dir); err != nil {
		return -1, fmt.Errorf("start the FUSE reaper: %w", err)
	}
	if os.Geteuid() == 0 {
		fd, err := unix.Open("/dev/fuse", unix.O_RDWR, 0)
		if err != nil {
			return -1, err
		}
		opts := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0", fd)
		if err := unix.Mount("cilocktest", dir, "fuse.cilocktest", unix.MS_NOSUID|unix.MS_NODEV, opts); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("mount fuse: %w", err)
		}
		return fd, nil
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(pair[0]) }()
	child := os.NewFile(uintptr(pair[1]), "fusermount-comm")
	defer func() { _ = child.Close() }()
	cmd := exec.Command("fusermount3", "-o", "fsname=cilocktest,subtype=cilocktest", "--", dir) //nolint:gosec // test helper
	cmd.ExtraFiles = []*os.File{child}
	cmd.Env = append(os.Environ(), "_FUSE_COMMFD=3")
	if out, err := cmd.CombinedOutput(); err != nil {
		return -1, fmt.Errorf("fusermount3: %w: %s", err, out)
	}
	buf, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(pair[0], buf, oob, 0)
	if err != nil {
		return -1, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) == 0 {
		return -1, fmt.Errorf("fusermount3 sent no descriptor: %w", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) == 0 {
		return -1, fmt.Errorf("fusermount3 sent no descriptor: %w", err)
	}
	return fds[0], nil
}

// fuseServe answers requests on fd until the file system is unmounted.
//
// A request from a thread of process blockTgid (the tracer) is never
// answered, except INIT and DESTROY, which the kernel sends on the mounter's
// and unmounter's behalf: whatever the tracer asks this file system, a
// lookup, a getattr, a statfs, an open or a read, it then waits forever, so a
// test sees any request the tracer makes, not only one that happens to meet a
// stopped server. 0 answers everyone.
func fuseServe(fd int, backing string, blockTgid int) error {
	buf := make([]byte, 1<<17)
	tgids := map[uint32]int{}
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOENT) {
			continue
		}
		if errors.Is(err, unix.ENODEV) {
			return nil // unmounted
		}
		if err != nil {
			return err
		}
		if n < 40 {
			return fmt.Errorf("short FUSE request: %d bytes", n)
		}
		req := buf[:n]
		op := binary.LittleEndian.Uint32(req[4:])
		unique := binary.LittleEndian.Uint64(req[8:])
		node := binary.LittleEndian.Uint64(req[16:])
		body := req[40:]
		if blockTgid != 0 && op != fuseInit && op != fuseDestroy && op != fuseForget &&
			requesterTgid(tgids, binary.LittleEndian.Uint32(req[32:])) == blockTgid {
			continue // never answered
		}
		if op == fuseDestroy {
			fuseReply(fd, unique, 0, nil)
			return nil
		}
		fuseAnswer(fd, op, unique, node, body, backing)
	}
}

// fuseAnswer answers one request as fuseServe does: f and d/f are the
// backing file, read through an open of it per OPEN. DESTROY is the
// caller's.
func fuseAnswer(fd int, op uint32, unique, node uint64, body []byte, backing string) {
	switch op {
	case fuseInit:
		fuseReplyInit(fd, unique)
	case fuseLookup:
		name := string(body[:max(0, len(body)-1)])
		child := uint64(0)
		switch {
		case name == "f" && (node == fuseRootID || node == fuseDirID):
			child = fuseFileID
		case name == "d" && node == fuseRootID:
			child = fuseDirID
		}
		if child == 0 {
			fuseReply(fd, unique, -int32(unix.ENOENT), nil)
			return
		}
		out := make([]byte, 40+88)
		binary.LittleEndian.PutUint64(out[0:], child)
		fuseAttr(out[40:], child, backing)
		fuseReply(fd, unique, 0, out)
	case fuseGetattr:
		out := make([]byte, 16+88)
		fuseAttr(out[16:], node, backing)
		fuseReply(fd, unique, 0, out)
	case fuseOpen:
		// The backing file is opened for every OPEN: a syscall the
		// ptrace tracer stops.
		bfd, err := unix.Open(backing, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			fuseReply(fd, unique, -int32(unix.EIO), nil)
			return
		}
		out := make([]byte, 16)
		binary.LittleEndian.PutUint64(out[0:], uint64(bfd)) //nolint:gosec // G115: an fd
		fuseReply(fd, unique, 0, out)
	case fuseRead:
		fh := int(binary.LittleEndian.Uint64(body[0:]))    //nolint:gosec // G115: our fd
		off := int64(binary.LittleEndian.Uint64(body[8:])) //nolint:gosec // G115: an offset
		size := binary.LittleEndian.Uint32(body[16:])
		data := make([]byte, size)
		m, err := unix.Pread(fh, data, off)
		if err != nil {
			fuseReply(fd, unique, -int32(unix.EIO), nil)
			return
		}
		fuseReply(fd, unique, 0, data[:m])
	case fuseRelease:
		_ = unix.Close(int(binary.LittleEndian.Uint64(body[0:]))) //nolint:gosec // G115: our fd
		fuseReply(fd, unique, 0, nil)
	case fuseFlush:
		fuseReply(fd, unique, 0, nil)
	case fuseForget:
		// no reply
	default:
		fuseReply(fd, unique, -int32(unix.ENOSYS), nil)
	}
}

// requesterTgid is the process of the thread that sent a FUSE request (the
// header carries the thread's id), memoized.
func requesterTgid(memo map[uint32]int, tid uint32) int {
	if g, ok := memo[tid]; ok {
		return g
	}
	g := -1
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid)); err == nil { //nolint:gosec // G304: a /proc status file
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					g = n
				}
			}
		}
	}
	memo[tid] = g
	return g
}

// fuseAttr fills a fuse_attr for node: a directory (the root, d), or the
// file with the backing file's size and permission bits (an executable
// backing file can be exec'd from the mount).
func fuseAttr(b []byte, node uint64, backing string) {
	binary.LittleEndian.PutUint64(b[0:], node)
	mode, nlink, size := uint32(syscall.S_IFDIR|0o755), uint32(2), uint64(0)
	if node == fuseFileID {
		mode, nlink = syscall.S_IFREG|0o644, 1
		var st unix.Stat_t
		if unix.Stat(backing, &st) == nil {
			size = uint64(st.Size) //nolint:gosec // G115: a size
			mode = syscall.S_IFREG | st.Mode&0o777
		}
	}
	binary.LittleEndian.PutUint64(b[8:], size)
	binary.LittleEndian.PutUint32(b[60:], mode)
	binary.LittleEndian.PutUint32(b[64:], nlink)
	binary.LittleEndian.PutUint32(b[68:], uint32(os.Getuid())) //nolint:gosec // G115: a uid
	binary.LittleEndian.PutUint32(b[72:], uint32(os.Getgid())) //nolint:gosec // G115: a gid
	binary.LittleEndian.PutUint32(b[80:], 4096)
}

// fuseReplyInit answers INIT: protocol 7.31, no optional features.
func fuseReplyInit(fd int, unique uint64) {
	out := make([]byte, 64)
	binary.LittleEndian.PutUint32(out[0:], 7)      // major
	binary.LittleEndian.PutUint32(out[4:], 31)     // minor
	binary.LittleEndian.PutUint32(out[8:], 1<<16)  // max_readahead
	binary.LittleEndian.PutUint32(out[20:], 1<<16) // max_write
	binary.LittleEndian.PutUint16(out[28:], 1)     // max_pages
	fuseReply(fd, unique, 0, out)
}

func fuseReply(fd int, unique uint64, errno int32, payload []byte) {
	out := make([]byte, 16+len(payload))
	binary.LittleEndian.PutUint32(out[0:], uint32(len(out))) //nolint:gosec // G115: small
	binary.LittleEndian.PutUint32(out[4:], uint32(errno))    //nolint:gosec // G115: a negative errno, as the ABI wants
	binary.LittleEndian.PutUint64(out[8:], unique)
	copy(out[16:], payload)
	_, _ = unix.Write(fd, out)
}
