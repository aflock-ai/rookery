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

package ebpf

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The race harness's helper commands. A race is two tasks and a name: one
// creates the file, the other opens it for write while it is being born and
// keeps the descriptor, so the creator's birth test sees the write count high.
// Two ways to land the open in the window, so a host with one CPU gets races
// as surely as one with many:
//
//   - holdspin: the racer opens the name in a tight loop from before the
//     creator creates it, on another CPU.
//   - watch/waitopen: the racer, pinned to the creator's CPU at a higher
//     real-time priority, sleeps on the directory's inotify. IN_CREATE is
//     queued inside the creator's create, which wakes the racer and preempts
//     the creator there, before its own open has taken the write count (at the
//     latest at the next point the kernel may reschedule); the racer then
//     opens the name and holds it. No timing is involved: the wakeup is the
//     create.
//
// A birth that raced under either way is judged from what the ledger kept.

var (
	bornHeldFD  atomic.Int64 // a racer's descriptor, -1 none
	bornWatchFD = -1
)

func init() { bornHeldFD.Store(-1) }

// bornRaceStep runs a racing command; ok is false for a command that is not
// one.
func bornRaceStep(f []string) (reply string, ok bool) {
	fail := func(err error) string { return "err " + err.Error() }
	switch f[0] {
	case "holdspin": // open f[1] for write in a tight loop until it opens or stophold, and keep it
		bornSpinStop.Store(false)
		bornSpinDone = make(chan struct{})
		go func(p string, done chan struct{}) {
			defer close(done)
			for !bornSpinStop.Load() {
				fd, err := unix.Open(p, unix.O_WRONLY|unix.O_CLOEXEC, 0)
				if err == nil {
					bornHeldFD.Store(int64(fd))
					return
				}
			}
		}(f[1], bornSpinDone)
		return "ok", true
	case "stophold": // stop holdspin; reply whether it holds a descriptor, which it then closes
		if bornSpinDone == nil {
			return "err no spin running", true
		}
		bornSpinStop.Store(true)
		<-bornSpinDone
		bornSpinDone = nil
		return bornRelease(), true
	case "release": // close the descriptor waitopen holds
		return bornRelease(), true
	case "watch": // watch directory f[1] for IN_CREATE
		fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
		if err != nil {
			return fail(err), true
		}
		if _, err := unix.InotifyAddWatch(fd, f[1], unix.IN_CREATE); err != nil {
			unix.Close(fd)
			return fail(err), true
		}
		bornWatchFD, bornWatchDir = fd, f[1]
		return "ok", true
	case "truncate": // truncate(2) by path
		if err := unix.Truncate(f[1], 0); err != nil {
			return fail(err), true
		}
		return "ok", true
	case "openwrite": // open f[1] for write and close it
		fd, err := unix.Open(f[1], unix.O_WRONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fail(err), true
		}
		unix.Close(fd)
		return "ok", true
	case "opentrunc": // O_RDONLY|O_TRUNC: no write mode, yet it truncates (and so takes the write count) after the open
		fd, err := unix.Open(f[1], unix.O_RDONLY|unix.O_TRUNC|unix.O_CLOEXEC, 0)
		if err != nil {
			return fail(err), true
		}
		unix.Close(fd)
		return "ok", true
	case "rtcheck": // can a thread of this process get SCHED_FIFO
		out := make(chan string, 1)
		go func() {
			runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
			attr := unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: 1, Priority: 1}
			if err := unix.SchedSetAttr(0, &attr, 0); err != nil {
				out <- "err " + err.Error()
				return
			}
			out <- "ok"
		}()
		return <-out, true
	case "uringreg": // open f[1] for write, register it as fixed file 0 of a new io_uring, keep both; reply the ring
		return bornUringReg(f[1]), true
	case "uringwrite": // take the ring (f[1] pid, f[2] fd, f[3] params) by pidfd_getfd and write fixed file 0 through it
		return bornUringWrite(f[1], f[2], f[3]), true
	case "recvfd": // listen on socket f[1], say armed, receive one descriptor over it and hold it
		return bornRecvFD(f[1]), true
	case "sendfd": // open f[1] for write, send the descriptor over socket f[2], and keep it
		return bornSendFD(f[1], f[2]), true
	case "openread":
		fd, err := unix.Open(f[1], unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fail(err), true
		}
		unix.Close(fd)
		return "ok", true
	case "armwait": // as waitopen, once it has said "armed": the caller is then sure the wait has begun
		fmt.Println("armed")
		return bornWaitOpen(f[1]), true
	case "waitopen": // wait for f[1] to be created in the watched directory, open it for write and hold it
		return bornWaitOpen(f[1]), true
	case "holdopen": // open f[1] for write and keep the descriptor (release closes it)
		fd, err := unix.Open(f[1], unix.O_WRONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fail(err), true
		}
		bornHeldFD.Store(int64(fd))
		return "ok", true
	case "writeheld": // write a byte through the descriptor holdopen keeps
		fd := bornHeldFD.Load()
		if fd < 0 {
			return "err no held descriptor", true
		}
		if _, err := unix.Write(int(fd), []byte("x")); err != nil {
			return fail(err), true
		}
		return "ok", true
	case "poison": // f[1] dir, f[2] n: n files, each opened for write, unlinked, written through the kept descriptor, then all closed together; reply their inode numbers
		n, err := strconv.Atoi(f[2])
		if err != nil {
			return fail(err), true
		}
		var inos []string
		var kept []int
		defer func() {
			for _, fd := range kept {
				unix.Close(fd)
			}
		}()
		for i := 0; i < n; i++ {
			p := filepath.Join(f[1], "poison"+strconv.Itoa(i))
			if err := unix.Mknod(p, unix.S_IFREG|0o644, 0); err != nil {
				return fail(err), true
			}
			var st unix.Stat_t
			if err := unix.Stat(p, &st); err != nil {
				return fail(err), true
			}
			fd, err := unix.Open(p, unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return fail(err), true
			}
			if err := unix.Unlink(p); err != nil {
				unix.Close(fd)
				return fail(err), true
			}
			kept = append(kept, fd) // every number stays taken until all are poisoned
			if _, werr := unix.Write(fd, []byte("x")); werr != nil {
				return fail(werr), true
			}
			inos = append(inos, strconv.FormatUint(st.Ino, 10))
		}
		return "ok " + strings.Join(inos, ","), true
	case "on": // on f[1] f[2] cmd...: run cmd on a thread of its own pinned to CPU f[1] at SCHED_FIFO priority f[2] (0: ordinary)
		if len(f) < 4 {
			return "err on cpu prio cmd", true
		}
		cpu, err1 := strconv.Atoi(f[1])
		prio, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil {
			return "err on: bad cpu or priority", true
		}
		out := make(chan string, 1)
		go func() {
			// The thread is never unlocked: the goroutine ends with it, so
			// neither the pin nor the priority outlives the command.
			runtime.LockOSThread()
			if err := bornPinThread(cpu, prio); err != nil {
				out <- "err on: " + err.Error()
				return
			}
			out <- bornReuseStep(f[3:])
		}()
		return <-out, true
	}
	return "", false
}

func bornRelease() string {
	fd := bornHeldFD.Swap(-1)
	if fd < 0 {
		return "ok none"
	}
	unix.Close(int(fd))
	return "ok held"
}

// bornWaitOpen sleeps on the watch until name is created, then opens it for
// write and holds it. It gives up after 10 s: a creator that never created
// must not hang the helper.
func bornWaitOpen(name string) string {
	if bornWatchFD < 0 {
		return "err no watch"
	}
	dir := bornWatchDir
	buf := make([]byte, 4096)
	for {
		fds := []unix.PollFd{{Fd: int32(bornWatchFD), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 10_000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return "err " + err.Error()
		}
		if n == 0 {
			return "err timeout waiting for " + name
		}
		got, err := unix.Read(bornWatchFD, buf)
		if err != nil {
			return "err " + err.Error()
		}
		for off := 0; off+unix.SizeofInotifyEvent <= got; {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			nameBytes := buf[off+unix.SizeofInotifyEvent : off+unix.SizeofInotifyEvent+int(ev.Len)]
			off += unix.SizeofInotifyEvent + int(ev.Len)
			end := 0
			for end < len(nameBytes) && nameBytes[end] != 0 {
				end++
			}
			if string(nameBytes[:end]) != name {
				continue
			}
			fd, err := unix.Open(filepath.Join(dir, name), unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return "err " + err.Error()
			}
			bornHeldFD.Store(int64(fd))
			return "ok"
		}
	}
}

// bornWatchDir is the directory "watch" watches, for waitopen's open.
var bornWatchDir string

// bornPinThread pins the calling (locked) thread to cpu and, for prio > 0,
// makes it SCHED_FIFO at that priority.
func bornPinThread(cpu, prio int) error {
	var set unix.CPUSet
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		return err
	}
	if prio > 0 {
		// A kernel or cgroup that refuses real-time priority leaves the pin,
		// which still runs both on one CPU; the run then races less often.
		attr := unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: 1 /* SCHED_FIFO */, Priority: uint32(prio)}
		_ = unix.SchedSetAttr(0, &attr, 0)
	}
	return nil
}

// bornRecvFD is the outsider that is handed a writable descriptor: the open
// file description is the sender's, the write count its opener's, and no open
// of this task's own runs.
func bornRecvFD(sock string) string {
	_ = unix.Unlink(sock)
	l, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "err " + err.Error()
	}
	defer unix.Close(l)
	if err := unix.Bind(l, &unix.SockaddrUnix{Name: sock}); err != nil {
		return "err " + err.Error()
	}
	if err := unix.Listen(l, 1); err != nil {
		return "err " + err.Error()
	}
	fmt.Println("armed")
	c, _, err := unix.Accept(l)
	if err != nil {
		return "err " + err.Error()
	}
	defer unix.Close(c)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(c, make([]byte, 1), oob, 0)
	if err != nil {
		return "err " + err.Error()
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		return fmt.Sprintf("err control messages %v %v", msgs, err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return fmt.Sprintf("err rights %v %v", fds, err)
	}
	bornHeldFD.Store(int64(fds[0]))
	return "ok"
}

// bornSendFD is the build task that opens a file for write and passes the
// descriptor to a task outside the build, keeping its own.
func bornSendFD(file, sock string) string {
	fd, err := unix.Open(file, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "err " + err.Error()
	}
	bornHeldFD.Store(int64(fd))
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "err " + err.Error()
	}
	defer unix.Close(s)
	if err := unix.Connect(s, &unix.SockaddrUnix{Name: sock}); err != nil {
		return "err " + err.Error()
	}
	if err := unix.Sendmsg(s, []byte{0}, unix.UnixRights(fd), nil, 0); err != nil {
		return "err " + err.Error()
	}
	return "ok"
}

// An io_uring write to a file another task registered: golang.org/x/sys/unix
// carries the syscall numbers and none of the structs, so they are spelled out
// (include/uapi/linux/io_uring.h; the same layout as the writer identity
// test's scenario n, commandrun/ebpf_writer_identity_linux_test.go).
const (
	uringOpWrite        = 23 // IORING_OP_WRITE
	uringSqeFixedFile   = 1  // IOSQE_FIXED_FILE
	uringRegisterFiles  = 2  // IORING_REGISTER_FILES
	uringEnterGetEvents = 1  // IORING_ENTER_GETEVENTS
	uringOffSqRing      = 0
	uringOffCqRing      = 0x8000000
	uringOffSqes        = 0x10000000
	uringEntries        = 8
)

// uringParams is struct io_uring_params (120 bytes).
type uringParams struct {
	SqEntries, CqEntries, Flags, SqThreadCPU, SqThreadIdle, Features, WqFd uint32
	Resv                                                                   [3]uint32
	SqOff                                                                  struct {
		Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
		UserAddr                                                        uint64
	}
	CqOff struct {
		Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
		UserAddr                                                        uint64
	}
}

var _ [120]byte = [unsafe.Sizeof(uringParams{})]byte{}

func uringParamBytes(p *uringParams) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Sizeof(*p))
}

// bornUringReg is the build task: it opens the file for write, registers the
// descriptor with a ring and keeps both. The outsider is given the ring, never
// the file.
func bornUringReg(file string) string {
	fd, err := unix.Open(file, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "err " + err.Error()
	}
	bornHeldFD.Store(int64(fd))
	var p uringParams
	r, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, uringEntries, uintptr(unsafe.Pointer(&p)), 0)
	if errno != 0 {
		return "unsupported io_uring_setup: " + errno.Error()
	}
	files := []int32{int32(fd)}
	if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_REGISTER, r, uringRegisterFiles, uintptr(unsafe.Pointer(&files[0])), 1, 0, 0); errno != 0 {
		return "err IORING_REGISTER_FILES: " + errno.Error()
	}
	return fmt.Sprintf("ok %d %d %s", os.Getpid(), r, hex.EncodeToString(uringParamBytes(&p)))
}

// bornUringWrite is the outsider: it takes the ring from the build task (the
// kernel refuses an io_uring descriptor over SCM_RIGHTS from 6.7) and submits
// one write to fixed file 0 from its own memory. The write's permission check
// runs in this task: no open, no receipt of the file.
func bornUringWrite(pidS, fdS, params string) string {
	var p uringParams
	raw, err := hex.DecodeString(params)
	if err != nil || len(raw) != len(uringParamBytes(&p)) {
		return fmt.Sprintf("err bad params (%v)", err)
	}
	copy(uringParamBytes(&p), raw)
	pid, err1 := strconv.Atoi(pidS)
	fd, err2 := strconv.Atoi(fdS)
	if err1 != nil || err2 != nil {
		return "err bad pid or fd"
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return "err pidfd_open: " + err.Error()
	}
	defer unix.Close(pidfd)
	ring, err := unix.PidfdGetfd(pidfd, fd, 0)
	if err != nil {
		return "err pidfd_getfd: " + err.Error()
	}
	defer unix.Close(ring)
	var maps [][]byte
	defer func() {
		for _, m := range maps {
			_ = unix.Munmap(m)
		}
	}()
	mm := func(off int64, n uint32) ([]byte, error) {
		m, err := unix.Mmap(ring, off, int(n), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
		if err == nil {
			maps = append(maps, m)
		}
		return m, err
	}
	sq, err := mm(uringOffSqRing, p.SqOff.Array+p.SqEntries*4)
	if err != nil {
		return "err mmap SQ ring: " + err.Error()
	}
	cq, err := mm(uringOffCqRing, p.CqOff.Cqes+p.CqEntries*16)
	if err != nil {
		return "err mmap CQ ring: " + err.Error()
	}
	sqes, err := mm(uringOffSqes, p.SqEntries*64)
	if err != nil {
		return "err mmap SQEs: " + err.Error()
	}
	u32 := func(b []byte, off uint32) *uint32 { return (*uint32)(unsafe.Pointer(&b[off])) }
	payload := []byte("evil\n")
	tail := atomic.LoadUint32(u32(sq, p.SqOff.Tail))
	idx := tail & *u32(sq, p.SqOff.RingMask)
	e := sqes[idx*64 : idx*64+64]
	clear(e)
	e[0], e[1] = uringOpWrite, uringSqeFixedFile // fd 0 is fixed file 0; offset 0
	binary.NativeEndian.PutUint64(e[16:], uint64(uintptr(unsafe.Pointer(&payload[0]))))
	binary.NativeEndian.PutUint32(e[24:], uint32(len(payload)))
	*u32(sq, p.SqOff.Array+idx*4) = idx
	atomic.StoreUint32(u32(sq, p.SqOff.Tail), tail+1)
	head := atomic.LoadUint32(u32(cq, p.CqOff.Head))
	enter := func(toSubmit uintptr) unix.Errno {
		_, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, uintptr(ring), toSubmit, 1, uringEnterGetEvents, 0, 0)
		return errno
	}
	completed := func() bool { return head != atomic.LoadUint32(u32(cq, p.CqOff.Tail)) }
	if err := uringSubmitAndWait(enter, completed, time.Now().Add(uringWaitBound)); err != nil {
		return "err " + err.Error()
	}
	res := int32(binary.NativeEndian.Uint32(cq[p.CqOff.Cqes+(head&*u32(cq, p.CqOff.RingMask))*16+8:]))
	atomic.StoreUint32(u32(cq, p.CqOff.Head), head+1)
	if res != int32(len(payload)) {
		return fmt.Sprintf("err write completed with %d, want %d", res, len(payload))
	}
	return "ok"
}

// uringWaitBound is how long the outsider waits for its one write to complete.
const uringWaitBound = 10 * time.Second

// uringSubmitAndWait submits one SQE and waits for a completion. When the
// submit succeeds but the wait is cut short (a signal or task work), the kernel
// returns the submitted count with no error and an empty CQ (#24627), so enter
// again with nothing to submit. EINTR means nothing was submitted: submit again.
func uringSubmitAndWait(enter func(toSubmit uintptr) unix.Errno, completed func() bool, deadline time.Time) error {
	toSubmit := uintptr(1)
	for {
		switch errno := enter(toSubmit); errno {
		case 0:
			toSubmit = 0
		case unix.EINTR:
		default:
			return fmt.Errorf("io_uring_enter: %w", errno)
		}
		if completed() {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("no completion")
		}
	}
}
