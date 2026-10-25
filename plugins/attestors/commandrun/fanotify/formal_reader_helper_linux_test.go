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

package fanotify

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The hand-written half of formal_reader_leangen_linux_test.go
// (formal/fanotify-trace, LoopTests.lean). It runs the real Handler.Run
// against a fake kernel that keeps the kernel's rules the model rests on:
//
//   - K1: an event waits until a response names its fd, or the group fd is
//     closed;
//   - K3: closing the group fd answers every waiting event;
//   - K4: an event's fd is created in this process's fd table when the event
//     is read, and if that fails the event is answered FAN_DENY and the read
//     returns the error if the event was the first of the call.
//
// The group fd is one end of a SOCK_SEQPACKET pair: the fake rings it to
// make poll report it readable, and the handler's responses arrive at the
// other end. Each case runs in a child process so its RLIMIT_NOFILE is its
// own.

const formalReaderEnv = "FORMAL_READER_CASE"

type formalReaderCase struct {
	name        string
	events      int
	limit       string // ample, tight
	fault       bool   // the read after the first fails with EIO
	fdError     bool   // the kernel reports fd errors in the event (FAN_REPORT_FD_ERROR)
	wantDenied  int    // -1: any (H2 broken)
	wantFailed  bool
	wantWaiting int
}

type formalReaderSpec struct {
	Events  int    `json:"events"`
	Limit   string `json:"limit"`
	Fault   bool   `json:"fault"`
	FDError bool   `json:"fdError"`
}

type formalReaderResult struct {
	Denied   int    `json:"denied"`
	Reported int    `json:"reported"` // the handler's KernelDenials
	Answered int    `json:"answered"`
	Released int    `json:"released"`
	Waiting  int    `json:"waiting"`
	Failed   bool   `json:"failed"`
	Closed   bool   `json:"closed"`
	Err      string `json:"err"`
}

const formalReaderMark = "FORMAL_READER_RESULT "

func runFormalReader(t *testing.T, cases []formalReaderCase) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := json.Marshal(formalReaderSpec{Events: tc.events, Limit: tc.limit, Fault: tc.fault, FDError: tc.fdError})
			if err != nil {
				t.Fatal(err)
			}
			child := exec.Command(os.Args[0], "-test.run=^TestFormalReaderLoopChild$", "-test.count=1")
			child.Env = append(os.Environ(), formalReaderEnv+"="+string(spec))
			out, err := combinedOutputArmed(child)
			var res *formalReaderResult
			for _, line := range strings.Split(string(out), "\n") {
				if rest, ok := strings.CutPrefix(line, formalReaderMark); ok {
					res = new(formalReaderResult)
					if jerr := json.Unmarshal([]byte(rest), res); jerr != nil {
						t.Fatalf("result line %q: %v", rest, jerr)
					}
				}
			}
			if res == nil {
				// A crashed child's cause is at the top of its output, and a
				// failure excerpt keeps the bottom: repeat the cause last.
				var cause []string
				for _, line := range strings.Split(string(out), "\n") {
					if strings.HasPrefix(line, "panic:") || strings.HasPrefix(line, "fatal error:") ||
						strings.HasPrefix(line, "goroutine ") && strings.Contains(line, "[running]") ||
						strings.Contains(line, "_test.go:") && len(cause) < 8 {
						cause = append(cause, line)
					}
				}
				t.Fatalf("the child printed no result (err %v):\n%s\ncause: %q", err, out, cause)
			}
			if err != nil {
				// A result is not a pass: a race report or a failed
				// cleanup after it still fails the case.
				t.Errorf("the child exited with %v after printing its result:\n%s", err, out)
			}
			if res.Reported != res.Denied {
				t.Errorf("FAN-7: the kernel denied %d opens and the handler reported %d", res.Denied, res.Reported)
			}
			if tc.wantDenied >= 0 && res.Denied != tc.wantDenied {
				t.Errorf("FAN-7: the kernel denied %d opens, want %d", res.Denied, tc.wantDenied)
			}
			if res.Failed != tc.wantFailed {
				t.Errorf("Run ended in an error: %v (%q), want %v", res.Failed, res.Err, tc.wantFailed)
			}
			if res.Failed && !res.Closed {
				t.Errorf("FAN-6: Run failed (%q) and left the group fd open with nobody reading it", res.Err)
			}
			if res.Waiting != tc.wantWaiting {
				t.Errorf("FAN-6: %d opens still wait after Run returned, want %d", res.Waiting, tc.wantWaiting)
			}
			if got := res.Answered + res.Released + res.Denied; got != tc.events {
				t.Errorf("accounting: answered %d + released %d + denied %d = %d, want %d events",
					res.Answered, res.Released, res.Denied, got, tc.events)
			}
		})
	}
}

// TestFormalReaderLoopChild is the child process of TestFormalReaderLoop.
// Without its environment variable it does nothing.
func TestFormalReaderLoopChild(t *testing.T) {
	raw := os.Getenv(formalReaderEnv)
	if raw == "" {
		return
	}
	var spec formalReaderSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatal(err)
	}
	switch spec.Limit {
	case "tight":
		setFormalFdLimit(t, 64)
	case "exhausted":
		// The runtime makes its poller (an epoll fd and an eventfd) the
		// first time a pollable file or a waited-on timer needs one. Make it
		// now with a pipe, which registers with the poller at once: made
		// after the fds run out, it fails with "netpollinit failed", a crash
		// of this harness that says nothing about the reader. Cilock's own
		// poller is long up by the time its fds can run out.
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = r.Close(), w.Close() }()
		setFormalFdLimit(t, 64)
		takeFormalFds(t, 3)
	}
	res := runFormalReaderCase(t, spec)
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(formalReaderMark + string(b))
}

// takeFormalFds opens fds until only free are left, as other code in cilock
// would: the reader's cap no longer fits (H2 broken).
func takeFormalFds(t *testing.T, free int) {
	t.Helper()
	var held []int
	for {
		fd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			break
		}
		held = append(held, fd)
	}
	if len(held) < free {
		t.Fatalf("only %d fds were free", len(held))
	}
	for _, fd := range held[len(held)-free:] {
		_ = unix.Close(fd)
	}
}

// setFormalFdLimit leaves this process `free` fds beyond those open now.
func setFormalFdLimit(t *testing.T, free int) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	lim.Cur = uint64(len(ents) + free)
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
}

func runFormalReaderCase(t *testing.T, spec formalReaderSpec) formalReaderResult {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(pair[1], true); err != nil {
		t.Fatal(err)
	}
	wake, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	k := &fakeKernel{group: pair[0], peer: pair[1], queued: spec.Events, fault: spec.Fault, fdError: spec.FDError,
		outstanding: map[int32]bool{}, closed: make(chan struct{})}
	t.Cleanup(func() { _ = unix.Close(pair[1]) })

	h := newCloseWriteHandler(t, t.TempDir())
	h.fd, h.wakeFd = pair[0], wake
	h.readFn = k.read
	h.fdErrors = spec.FDError
	k.ring()
	go k.serve()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- h.Run(ctx) }()

	var res formalReaderResult
	deadline := time.After(20 * time.Second)
	var err2 error
	done := false
	for !done {
		select {
		case err2 = <-runErr:
			done = true
		case <-time.After(10 * time.Millisecond):
			if !spec.Fault && k.settled(spec.Events) {
				cancel()
				err2 = <-runErr
				done = true
			}
		case <-deadline:
			t.Fatalf("Run neither settled the events nor returned in 20s (%s)", k.String())
		}
	}
	if err2 != nil {
		res.Failed, res.Err = true, err2.Error()
		// FAN-6: a failed Run has closed the group fd; give the fake a moment
		// to see the end of its peer.
		select {
		case <-k.closed:
		case <-time.After(2 * time.Second):
		}
	}
	select {
	case <-k.closed:
		res.Closed = true
	default:
	}
	k.mu.Lock()
	k.drainLocked()
	res.Denied, res.Answered, res.Released = k.denied, k.answered, k.released
	res.Waiting = k.queued + len(k.outstanding)
	k.mu.Unlock()
	res.Reported = int(h.GetStats().KernelDenials) //nolint:gosec // G115: a small count
	_ = h.Close()
	return res
}

// fakeKernel is the kernel side of one group.
type fakeKernel struct {
	group, peer int
	fault       bool
	fdError     bool // deliver a failed fd in the event, as FAN_REPORT_FD_ERROR does

	mu          sync.Mutex
	queued      int
	outstanding map[int32]bool // reported, not yet answered
	answered    int
	denied      int
	released    int
	reads       int
	closed      chan struct{}
	isClosed    bool
}

func (k *fakeKernel) String() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return fmt.Sprintf("queued %d outstanding %d answered %d denied %d released %d reads %d",
		k.queued, len(k.outstanding), k.answered, k.denied, k.released, k.reads)
}

func (k *fakeKernel) settled(events int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.drainLocked()
	return k.answered+k.denied+k.released == events
}

// ring makes the group fd readable.
func (k *fakeKernel) ring() { _, _ = unix.Write(k.peer, []byte{1}) }

// serve consumes responses until the group fd is closed.
func (k *fakeKernel) serve() {
	fds := []unix.PollFd{{Fd: int32(k.peer), Events: unix.POLLIN}}
	for {
		if _, err := unix.Poll(fds, 50); err != nil && !errors.Is(err, unix.EINTR) {
			return
		}
		k.mu.Lock()
		k.drainLocked()
		stop := k.isClosed
		k.mu.Unlock()
		if stop {
			return
		}
	}
}

// drainLocked takes every response waiting at the peer. A response naming a
// reported fd answers it (K2); the end of the stream is the group fd's close,
// which answers everything still waiting (K3). read takes them again after
// each fd it creates, so a response is never matched to a later event that
// reuses its fd number: the handler writes it before closing the fd.
func (k *fakeKernel) drainLocked() {
	buf := make([]byte, 64)
	for !k.isClosed {
		n, err := unix.Read(k.peer, buf)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return
		}
		if err != nil || n == 0 {
			k.released += k.queued + len(k.outstanding)
			k.queued, k.outstanding = 0, map[int32]bool{}
			k.isClosed = true
			close(k.closed)
			return
		}
		if n == 8 {
			fd := int32(binary.LittleEndian.Uint32(buf))
			if k.outstanding[fd] {
				delete(k.outstanding, fd)
				k.answered++
			}
		}
	}
}

// read is the handler's read(2) on the group fd (K4).
func (k *fakeKernel) read(fd int, buf []byte) (int, error) {
	var bell [8]byte
	_, _ = unix.Read(fd, bell[:]) // take the doorbell
	k.mu.Lock()
	defer k.mu.Unlock()
	k.drainLocked()
	k.reads++
	if k.fault && k.reads == 2 {
		return 0, unix.EIO
	}
	const size = 24
	n := 0
	for n+size <= len(buf) && k.queued > 0 {
		efd, err := unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			k.queued--
			k.denied++ // the kernel answers it FAN_DENY itself
			if k.fdError {
				// FAN_REPORT_FD_ERROR: the event is delivered, its fd the error.
				errno, _ := err.(unix.Errno)
				putFormalEvent(buf[n:], -int32(errno)) //nolint:gosec // G115: an errno
				n += size
				continue
			}
			if n == 0 {
				k.ringLaterLocked()
				return 0, err
			}
			break
		}
		// The fd's last holder was answered before it was closed, so its
		// response is at the peer now: take it before the number is reused.
		k.drainLocked()
		k.queued--
		k.outstanding[int32(efd)] = true    //nolint:gosec // G115: an fd
		putFormalEvent(buf[n:], int32(efd)) //nolint:gosec // G115: an fd
		n += size
	}
	k.ringLaterLocked()
	return n, nil
}

// putFormalEvent writes one FAN_OPEN_PERM event from this process for fd.
func putFormalEvent(b []byte, fd int32) {
	const size = 24
	binary.LittleEndian.PutUint32(b, size)
	b[4] = unix.FANOTIFY_METADATA_VERSION
	binary.LittleEndian.PutUint16(b[6:], size)
	binary.LittleEndian.PutUint64(b[8:], unix.FAN_OPEN_PERM)
	binary.LittleEndian.PutUint32(b[16:], uint32(fd))          //nolint:gosec // G115: the wire format
	binary.LittleEndian.PutUint32(b[20:], uint32(os.Getpid())) //nolint:gosec // G115: the wire format
}

// ringLaterLocked keeps the group fd readable while events remain, and once
// more after the first read when a fault is due.
func (k *fakeKernel) ringLaterLocked() {
	if k.queued > 0 || (k.fault && k.reads == 1) {
		k.ring()
	}
}
