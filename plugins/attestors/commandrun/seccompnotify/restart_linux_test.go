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

package seccompnotify

import (
	"os"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fakeKernel answers the two ioctls a notification ends in, so a loss can be
// scripted without a signal race.
type fakeKernel struct {
	lose    map[uint64]bool  // notification IDs whose tracee left the wait
	sendErr map[uint64]error // IDs whose reply fails with something other than ENOENT
}

func (f *fakeKernel) valid(id uint64) bool { return !f.lose[id] }
func (f *fakeKernel) send(id uint64) unix.Errno {
	if f.sendErr[id] != nil {
		return unix.EINVAL
	}
	return 0
}

// fakeSession is a Session whose kernel is f. The path argument points into this
// test process's own memory, which notifPath reads through /proc/<pid>/mem.
func fakeSession(f *fakeKernel) *Session {
	s := &Session{abi: nativeABI(), over: make(chan struct{}), seen: map[string]struct{}{}, gaps: map[string]int{}, byNR: map[uint32]named{}}
	for _, e := range s.abi.trap {
		if sp, ok := specs[e.name]; ok {
			s.byNR[e.nr] = named{e.name, sp}
		}
	}
	s.idValid, s.send = f.valid, f.send
	return s
}

// openatNotif is a notification for openat(AT_FDCWD, path, O_RDONLY) from thread
// tid, received after the thread's notification prev (0: its first).
func openatNotif(s *Session, id, prev uint64, tid uint32, path *byte) queued {
	return queued{seq: id, prev: prev, notif: notif{ID: id, PID: tid, NR: unix.SYS_OPENAT, Arch: s.abi.audit,
		Args: [6]uint64{uint64(uint32(atFDCWD & 0xffffffff)), uint64(uintptr(unsafe.Pointer(path))), 0}}}
}

// pinned keeps every test string on the heap: a string whose address is only
// ever stored as a uintptr could otherwise live on the goroutine stack, which the
// runtime moves (always under -race), and the address would change between calls.
var pinned []*byte

func cstr(s string) *byte {
	b := append([]byte(s), 0)
	pinned = append(pinned, &b[0])
	return &b[0]
}

func lostSet(ids ...uint64) *fakeKernel {
	f := &fakeKernel{lose: map[uint64]bool{}}
	for _, id := range ids {
		f.lose[id] = true
	}
	return f
}

func wantGaps(t *testing.T, s *Session, lost int) {
	t.Helper()
	s.settleLosses()
	if g := s.Gaps(); g[GapNotificationLost] != lost || len(g) > 1 {
		t.Fatalf("gaps = %v, want %d x %s and nothing else", g, lost, GapNotificationLost)
	}
}

var tid = uint32(os.Getpid())

// A signalled tracee's syscall is restarted by the kernel, which files a fresh
// notification with the same arguments. That one is observed afresh, so the lost
// first one is not a gap.
func TestLostNotificationFollowedByItsRestartIsNotAGap(t *testing.T) {
	s := fakeSession(lostSet(1))
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 2, 1, tid, p))
	wantGaps(t, s, 0)
	if ev := s.Events(); len(ev) != 1 || ev[0].Path != "/etc/hostname" {
		t.Fatalf("events = %+v, want one read of /etc/hostname", ev)
	}
}

// The adversarial case: nothing ever re-asks. We cannot show the syscall was
// observed, so the read set is incomplete.
func TestLostNotificationWithNoRestartStaysAGap(t *testing.T) {
	s := fakeSession(lostSet(1))
	s.handle(openatNotif(s, 1, 0, tid, cstr("/etc/hostname")))
	wantGaps(t, s, 1)
}

// A later notification only vouches for a loss when every argument matches: a
// different path pointer is a different syscall.
func TestLostNotificationIsNotResolvedByADifferentCall(t *testing.T) {
	s := fakeSession(lostSet(1))
	s.handle(openatNotif(s, 1, 0, tid, cstr("/etc/hostname")))
	s.handle(openatNotif(s, 2, 1, tid, cstr("/etc/hostname"))) // other pointer
	wantGaps(t, s, 1)
}

// Another thread issuing the same call does not restart this thread's syscall.
func TestLostNotificationIsNotResolvedByAnotherThread(t *testing.T) {
	s := fakeSession(lostSet(1))
	p := cstr("/etc/hostname")
	// A second thread of this process: its /proc/<tid>/mem is readable too. Keep
	// asking until the runtime hands us a thread that is not the main one.
	stop := make(chan struct{})
	defer close(stop)
	tids := make(chan uint32)
	var otherTid uint32
	for otherTid == 0 || otherTid == tid {
		go func() {
			runtime.LockOSThread()
			select {
			case tids <- uint32(unix.Gettid()):
				<-stop // the thread dies with the goroutine, taking /proc/<tid> with it
			case <-stop:
			}
		}()
		otherTid = <-tids
	}
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 2, 0, otherTid, p)) // its first notification
	wantGaps(t, s, 1)
}

// Only an answered notification vouches: a restart that is itself lost leaves
// the syscall unobserved.
func TestRestartThatIsAlsoLostDoesNotResolve(t *testing.T) {
	s := fakeSession(lostSet(1, 2))
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 2, 1, tid, p))
	wantGaps(t, s, 2)
}

// A chain of interrupted attempts ends in one answered notification, which covers all of them.
func TestChainOfRestartsEndingInAnAnswerIsNotAGap(t *testing.T) {
	s := fakeSession(lostSet(1, 2))
	p := cstr("/etc/hostname")
	for id := uint64(1); id <= 3; id++ {
		s.handle(openatNotif(s, id, id-1, tid, p))
	}
	wantGaps(t, s, 0)
}

// Four workers handle notifications concurrently, so the restart can be answered
// before the worker holding the original notices it was lost. Order of handling
// must not matter, only the order the reader received them in.
func TestRestartAnsweredBeforeTheLossIsNoticedIsNotAGap(t *testing.T) {
	s := fakeSession(lostSet(1, 2))
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 3, 2, tid, p))
	s.handle(openatNotif(s, 2, 1, tid, p))
	s.handle(openatNotif(s, 1, 0, tid, p))
	wantGaps(t, s, 0)
}

// An answer older than the loss is not its restart.
func TestEarlierAnswerDoesNotResolveALaterLoss(t *testing.T) {
	s := fakeSession(lostSet(2))
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 2, 1, tid, p))
	wantGaps(t, s, 1)
}

// A restart is the thread's very next notification. Another call in between
// means the thread moved on, and a later call with the same arguments (a loop
// reusing its buffer) proves nothing about the lost one.
func TestCallInBetweenIsNotARestart(t *testing.T) {
	s := fakeSession(lostSet(1))
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 2, 1, tid, cstr("/etc/hosts")))
	s.handle(openatNotif(s, 3, 2, tid, p))
	wantGaps(t, s, 1)
}

// The thread takes EINTR, skips the call and reuses the same path buffer for a
// different file: registers match, memory does not. That is not a restart, so the
// loss stays a gap (the second call is observed on its own).
func TestBufferReuseAfterAnInterruptedCallIsNotARestart(t *testing.T) {
	s := fakeSession(lostSet(1))
	buf := append([]byte("/etc/hostname"), 0)
	pinned = append(pinned, &buf[0])
	s.handle(openatNotif(s, 1, 0, tid, &buf[0]))
	copy(buf, "/etc/hosts\x00")
	s.handle(openatNotif(s, 2, 1, tid, &buf[0]))
	wantGaps(t, s, 1)
	for _, p := range []string{"/etc/hostname", "/etc/hosts"} { // both paths stay in the read set
		if !has(s.Events(), "open", p, false) {
			t.Fatalf("%s missing from %+v", p, s.Events())
		}
	}
}

// The same buffer holding the same bytes is the restart.
func TestBufferReuseWithSameBytesIsARestart(t *testing.T) {
	s := fakeSession(lostSet(1))
	buf := append([]byte("/etc/hostname"), 0)
	pinned = append(pinned, &buf[0])
	s.handle(openatNotif(s, 1, 0, tid, &buf[0]))
	s.handle(openatNotif(s, 2, 1, tid, &buf[0]))
	wantGaps(t, s, 0)
}

// A loss waits for its restart however many other notifications come between
// (a real run has hundreds of thousands).
func TestLossStillCoveredAfterManyOtherNotifications(t *testing.T) {
	s := fakeSession(lostSet(1))
	s.gen = 4
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 1, 0, tid, p))
	for i := uint64(0); i < 100; i++ { // an unrelated chain, answered
		s.handle(openatNotif(s, 100+i, 99+i, tid, cstr("/etc/hosts")))
	}
	s.handle(openatNotif(s, 2, 1, tid, p))
	s.settleLosses()
	if g := s.Gaps(); len(g) != 0 {
		t.Fatalf("gaps = %v, want none", g)
	}
}

// The vouching notification can age out of the two-generation memory before a slow
// worker notices the loss. That is a gap, never a silent cover.
func TestLossNoticedAfterItsVouchAgedOutIsAGap(t *testing.T) {
	s := fakeSession(lostSet(1))
	s.gen = 4
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 2, 1, tid, p)) // the restart, answered first
	for i := uint64(0); i < 100; i++ {
		s.handle(openatNotif(s, 100+i, 99+i, tid, cstr("/etc/hosts")))
	}
	s.handle(openatNotif(s, 1, 0, tid, p)) // the loss, noticed last
	wantGaps(t, s, 1)
}

// A loss on a notification we never observed (unknown syscall) has nothing a
// restart could stand in for; it is a gap at once.
func TestLossOfAnUnobservedNotificationIsAGapAtOnce(t *testing.T) {
	s := fakeSession(lostSet(1))
	q := openatNotif(s, 1, 0, tid, cstr("/x"))
	q.NR = 99999
	s.handle(q)
	if g := s.Gaps(); g[GapPathUnreadable] != 1 {
		t.Fatalf("gaps = %v, want %s", g, GapPathUnreadable)
	}
}

// A loss whose observation failed has nothing to match a restart against.
func TestLossOfAnUnreadablePathIsAGapAtOnce(t *testing.T) {
	s := fakeSession(lostSet(1))
	q := openatNotif(s, 1, 0, tid, cstr("/x"))
	q.Args[1] = 8 // unmapped
	s.handle(q)
	if g := s.Gaps(); g[GapNotificationLost] != 1 || g[GapPathUnreadable] != 1 {
		t.Fatalf("gaps = %v, want one each of %s and %s", g, GapNotificationLost, GapPathUnreadable)
	}
}

// Only ENOENT means the tracee left the wait. Any other failure to answer is a
// gap, restart or no restart.
func TestReplyFailureOtherThanENOENTIsAGap(t *testing.T) {
	s := fakeSession(&fakeKernel{sendErr: map[uint64]error{1: unix.EINVAL}})
	p := cstr("/etc/hostname")
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 2, 1, tid, p))
	wantGaps(t, s, 1)
}

// The bookkeeping is bounded: past the bound a loss is a gap even when its
// restart is right behind it.
func TestLossesPastTheBoundAreGaps(t *testing.T) {
	s := fakeSession(lostSet(1, 3))
	s.maxLost = 1
	p, q := cstr("/etc/hostname"), cstr("/etc/hosts")
	s.handle(openatNotif(s, 1, 0, tid, p))
	s.handle(openatNotif(s, 3, 0, tid+0, q)) // second pending loss: over the bound
	s.handle(openatNotif(s, 2, 1, tid, p))
	s.handle(openatNotif(s, 4, 3, tid, q))
	wantGaps(t, s, 1)
}
