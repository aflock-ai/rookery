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

package seccompnotify

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ErrUnsupported means the recorder cannot run here; fall back to the declared key.
var ErrUnsupported = errors.New("seccompnotify: unsupported")

const (
	GapIOUring          = "io-uring-used"
	GapCompatArch       = "compat-arch-unobserved"
	GapPathRace         = "path-race-detected"
	GapNotificationLost = "notification-lost"
	GapPathUnreadable   = "path-unreadable"
	GapSurvivors        = "background-process-survived"
	GapCollectorFailed  = "collector-failed"
)

// Event is one path the command asked the kernel about: the request, not the
// outcome (entry-only), so a probe of a missing path looks like any other.
type Event struct {
	PID     int
	Syscall string
	Kind    string
	Path    string // absolute, lexically cleaned, symlinks not followed
	Write   bool
}

// notif and notifResp mirror struct seccomp_notif and seccomp_notif_resp.
type notif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	NR    int32
	Arch  uint32
	IP    uint64
	Args  [6]uint64
}

type notifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

const (
	ioctlNotifIDValid = 0x40082102 // SECCOMP_IOCTL_NOTIF_ID_VALID
	workers           = 4
	drainLimit        = 2 * time.Second
	hupGrace          = 200 * time.Millisecond
	recvTimeout       = 15 * time.Second // how long the shim has to hand over the listener
)

type named struct {
	name string
	spec spec
}

// Session is one recorded command.
type Session struct {
	cmd  *exec.Cmd
	fd   int
	abi  abi
	byNR map[uint32]named

	done   atomic.Bool
	over   chan struct{} // listener hung up: no filtered process left
	queued atomic.Int64  // received, not yet answered
	mu     sync.Mutex
	seen   map[string]struct{}
	events []Event
	gaps   map[string]int
}

// Start runs cmd under the recorder; ExtraFiles must be empty (the shim claims
// descriptor 3). Call Wait, not cmd.Wait.
func Start(cmd *exec.Cmd) (*Session, error) {
	if cmd.Err != nil {
		return nil, cmd.Err
	}
	if len(cmd.ExtraFiles) > 0 {
		return nil, errors.New("seccompnotify: ExtraFiles must be empty")
	}
	if ok, why := Available(); !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, why)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parentEnd := pair[0]
	child := os.NewFile(uintptr(pair[1]), "sn-shim")
	target, args := cmd.Path, cmd.Args
	if len(args) == 0 {
		args = []string{target}
	}
	cmd.Path = "/proc/self/exe"
	cmd.Args = append([]string{shimArg0, target}, args...)
	cmd.Env = append(cmd.Environ(), shimEnv+"=1") // Environ keeps exec's PWD fix-up for cmd.Dir
	cmd.ExtraFiles = []*os.File{child}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = drainLimit // survivors holding stdout must not hold Wait
	}
	if err = cmd.Start(); err != nil {
		_ = child.Close()
		_ = unix.Close(parentEnd)
		return nil, err
	}
	_ = child.Close()
	fd, err := recvListener(parentEnd, recvTimeout)
	_ = unix.Close(parentEnd)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	s := &Session{cmd: cmd, fd: fd, abi: nativeABI(), over: make(chan struct{}), seen: map[string]struct{}{}, gaps: map[string]int{}, byNR: map[uint32]named{}}
	for _, e := range s.abi.trap {
		if sp, ok := specs[e.name]; ok {
			s.byNR[e.nr] = named{e.name, sp}
		}
	}
	go s.run()
	return s, nil
}

// recvListener reads the listener from the shim, or why it could not make one.
// budget bounds the whole wait, signals included.
func recvListener(sock int, budget time.Duration) (int, error) {
	buf := make([]byte, 512)
	oob := make([]byte, unix.CmsgSpace(4))
	var n, oobn int
	var err error
	// A receive with a timeout is never restarted after a signal, so EINTR is
	// routine: retry with only the time that is left (a zero timeout means forever).
	for end := time.Now().Add(budget); ; {
		left := max(time.Until(end), time.Millisecond)
		tv := unix.NsecToTimeval(left.Nanoseconds())
		_ = unix.SetsockoptTimeval(sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		if n, oobn, _, _, err = unix.Recvmsg(sock, buf, oob, unix.MSG_CMSG_CLOEXEC); err != unix.EINTR {
			break
		}
		if !time.Now().Before(end) {
			err = unix.EAGAIN
			break
		}
	}
	if err != nil {
		return -1, fmt.Errorf("seccompnotify: shim: %w", err)
	}
	if msgs, perr := unix.ParseSocketControlMessage(oob[:oobn]); perr == nil && len(msgs) > 0 {
		if fds, perr := unix.ParseUnixRights(&msgs[0]); perr == nil && len(fds) == 1 {
			return fds[0], nil
		}
	}
	if n > 0 && buf[0] == 'E' {
		return -1, fmt.Errorf("%w: %s", ErrUnsupported, buf[1:n])
	}
	return -1, errors.New("seccompnotify: shim exited before sending the listener")
}

// Wait waits for the command and its queued notifications. A process left
// running keeps the filter, so the listener stays served (closing it would
// fail its syscalls with ENOSYS) and the leftover is reported as a gap.
func (s *Session) Wait() error {
	err := s.cmd.Wait()
	if errors.Is(err, exec.ErrWaitDelay) { // a survivor holds stdout; it is reported below
		err = nil
	}
	s.done.Store(true)
	for end := time.Now().Add(drainLimit); s.queued.Load() > 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	select {
	case <-s.over: // the reader saw POLLHUP: nothing filtered is left
	case <-time.After(hupGrace):
		s.gap(GapSurvivors)
	}
	return err
}

// Events returns the distinct (kind, write, path) records, first-seen order.
func (s *Session) Events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...)
}

// Gaps returns each gap kind with how many times it was hit.
func (s *Session) Gaps() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.gaps)
}

func (s *Session) gap(kind string) {
	s.mu.Lock()
	s.gaps[kind]++
	s.mu.Unlock()
}

func (s *Session) record(e Event) {
	key := e.Kind + "\x00" + strconv.FormatBool(e.Write) + "\x00" + e.Path
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.seen[key]; dup {
		return
	}
	s.seen[key] = struct{}{}
	s.events = append(s.events, e)
}

func ioctl(fd int, req uintptr, p unsafe.Pointer) unix.Errno {
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(p))
	return e
}

func ioctlRetry(fd int, req uintptr, p unsafe.Pointer) (e unix.Errno) {
	for e = unix.EINTR; e == unix.EINTR; {
		e = ioctl(fd, req, p)
	}
	return e
}

// run is the single reader; a small pool does the memory reads. It stops on
// POLLHUP, which means no process carries the filter any more.
func (s *Session) run() {
	defer close(s.over)
	defer func() { _ = unix.Close(s.fd) }()
	work := make(chan notif, 64)
	var pool sync.WaitGroup
	for i := 0; i < workers; i++ {
		pool.Add(1)
		go func() {
			defer pool.Done()
			for n := range work {
				s.handle(n)
				s.queued.Add(-1)
			}
		}()
	}
loop:
	for {
		pfd := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(pfd, 50)
		switch {
		case err == unix.EINTR:
			continue
		case err != nil:
			s.gap(GapCollectorFailed)
			break loop
		case n == 0:
		case pfd[0].Revents&unix.POLLIN != 0:
			var nt notif // the kernel requires the request zeroed
			switch e := ioctl(s.fd, unix.SECCOMP_IOCTL_NOTIF_RECV, unsafe.Pointer(&nt)); e {
			case 0:
				s.queued.Add(1)
				work <- nt
			case unix.ENOENT, unix.EINTR, unix.EAGAIN:
			default:
				s.gap(GapCollectorFailed)
				break loop
			}
		case pfd[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0:
			s.gap(GapCollectorFailed)
			break loop
		case pfd[0].Revents&unix.POLLHUP != 0:
			break loop
		}
	}
	close(work)
	pool.Wait()
}

func (s *Session) respond(n notif) {
	r := notifResp{ID: n.ID, Flags: unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE}
	if e := ioctlRetry(s.fd, unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&r)); e != 0 {
		s.gap(GapNotificationLost) // ENOENT: the tracee died or was signalled while we worked
	}
}

func (s *Session) valid(n notif) bool {
	id := n.ID
	return ioctlRetry(s.fd, ioctlNotifIDValid, unsafe.Pointer(&id)) != unix.ENOENT // any other failure: answer anyway, never strand the tracee
}

// handle records one notification and lets the syscall run. Each one ends in a
// response or a lost-notification gap.
func (s *Session) handle(n notif) {
	nm, known := s.byNR[uint32(n.NR)]
	switch {
	case n.Arch != s.abi.audit || (s.abi.x32 && uint32(n.NR)&x32SyscallBit != 0):
		s.gap(GapCompatArch)
	case !known:
		s.gap(GapPathUnreadable)
	case nm.spec.kind == "gap":
		s.gap(GapIOUring)
	default:
		s.observe(n, nm)
		if !s.valid(n) {
			s.gap(GapNotificationLost)
			return
		}
	}
	s.respond(n)
}

func (s *Session) observe(n notif, nm named) {
	pid, sp := int(n.PID), nm.spec
	p, err := notifPath(pid, n.Args, sp)
	if err != nil {
		s.gap(GapPathUnreadable)
		return
	}
	if p == "" {
		return // ENOENT, nothing to record
	}
	ev := Event{PID: pid, Syscall: nm.name, Kind: sp.kind, Path: p, Write: sp.write}
	if sp.flags >= 0 && sp.kind == "open" {
		flags := n.Args[sp.flags]
		if sp.openHow { // struct open_how: flags is the first u64
			f, rerr := readU64(pid, flags)
			if rerr != nil {
				s.gap(GapPathUnreadable)
				return
			}
			flags = f
		}
		ev.Write = isWriteOpen(flags)
	}
	s.record(ev)
	// A differing second read means the tracee rewrote the string (a sloppy racer).
	if sp.path >= 0 {
		if again, err2 := notifPath(pid, n.Args, sp); err2 == nil && again != p {
			s.gap(GapPathRace)
			ev.Path = again
			s.record(ev)
		}
	}
}
