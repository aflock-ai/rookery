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
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// Parking: hash with the tracee held, off the tracer thread.
// (docs/design/planned/trace-core-shared-pipeline.md section 5)
//
// The ptrace tracer hashes an opened file at the openat exit stop and an
// exec'd image at PTRACE_EVENT_EXEC, with the tracee held in ptrace-stop so
// that the descriptor and the image are exactly what they were when the
// kernel returned. Doing that on the tracer thread means every other tracee
// waits for the hash, and ebpf.SettleForRead sleeps up to 50 ms for any file
// written in the last 50 ms (every object file a linker reads): 14.8 of 36.9
// seconds of tracer time in `make -j8` of zstd.
//
// A parked hash keeps the tracee exactly as held as before, so the bytes
// hashed, the settle, the bracket and the proof are untouched. What changes
// is who waits: the tracer starts the hash in a goroutine, does not resume
// that tracee, and carries on serving the rest. The result comes back on a
// channel and is applied to the record on the tracer thread (the record has
// one writer), and only then is the tracee resumed.
//
// ptrace requests may only come from the tracer thread, and a goroutine cannot
// wake a thread blocked in wait4 (Go installs its signal handlers with
// SA_RESTART), so while any tracee is parked the tracer polls wait4 with
// WNOHANG and a short sleep instead of blocking.

// EnvVarPtraceAsyncHash set to "off" keeps the ptrace tracer hashing opened
// files and exec'd images on the tracer thread. The kill switch for parking.
const EnvVarPtraceAsyncHash = "CILOCK_PTRACE_ASYNC_HASH"

// parkPoll is how long an idle tracer with parked tracees sleeps between
// looks at the kernel's wait queue; it bounds how long a finished hash waits
// for its tracee to be resumed.
//
// It starts short, because most hashes finish within a few polls, and backs
// off while nothing happens so an idle tracer waiting on one long hash does
// not spin.
const (
	parkPollMin = 20 * time.Microsecond
	parkPollMid = 50 * time.Microsecond
	parkPollMax = 100 * time.Microsecond
)

// parkMaxInflight bounds the hashes running or waiting to be collected. Each
// holds one or two file descriptors, and past the bound a hash simply runs
// inline as it always did.
const parkMaxInflight = 128

// ptraceHashGate, when set by a test, is called with the kind ("open" or
// "exec") and path of a hash just before it is measured.
var ptraceHashGate func(kind, path string)

// ptraceExecHeld, when set by a test, is called on the tracer thread with the
// tid of an exec entry that holdForParkedSibling has just held.
var ptraceExecHeld func(tid int)

// parkedHashJobs counts hashes run off the tracer thread, for tests.
var parkedHashJobs atomic.Int64

// parkedJob is one tracee held while its hash runs.
type parkedJob struct {
	pid     int
	sig     int // the signal to resume with, set by the loop once the stop is handled
	started time.Time
	// ownedOnly: the result is applied only if the tracee is still the one
	// the job was started for. An exec measurement is about a live process at
	// its exec stop; once that process is gone, the measurement describes
	// nothing in the record. An open's hash is of a pinned descriptor and
	// stands whatever became of the tracee.
	ownedOnly bool
	// fresh until the loop has handled the stop that started the job and
	// decided not to resume. Only a fresh job is claimed by that decision, so
	// a later report for the same tid can never be mistaken for it.
	fresh bool
}

// parkResult is a finished hash on its way back to the tracer thread.
type parkResult struct {
	job      *parkedJob
	apply    func() // nil when the hash panicked; the tracee is resumed regardless
	finished time.Time
}

// heldTracee is a tracee kept at its execve entry until the parked threads of
// its group have been resumed (holdForParkedSibling).
type heldTracee struct {
	pid, sig int
}

// parker holds the state of parked hashes. Everything but the goroutines'
// own work is touched by the tracer thread only.
type parker struct {
	enabled  bool
	jobs     map[int]*parkedJob // tracees currently held, by tid
	inflight int                // goroutines started and not yet collected
	sem      chan struct{}      // bounds goroutines (and the fds they hold)
	done     chan parkResult
	// held: exec entries waiting for their group's parked threads, by group;
	// heldBy: the group each held tid is in, so an exit drops it (unpark).
	held   map[int][]heldTracee
	heldBy map[int]int
	// resumeFn replaces the PTRACE_SYSCALL resume in tests; peekFn replaces
	// the wait4(tid, WNOHANG) that checks for a pending report before it.
	resumeFn func(pid, sig int) error
	peekFn   func(pid int) (int, unix.WaitStatus, error)
}

func parkEnabled() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv(EnvVarPtraceAsyncHash)), "off")
}

// initPark enables parking for the event loop that is about to start.
func (p *ptraceContext) initPark() {
	if !parkEnabled() {
		return
	}
	// PR_SET_TIMERSLACK applies to the calling thread: the tracer's.
	_ = unix.Prctl(unix.PR_SET_TIMERSLACK, 1, 0, 0, 0)
	p.park = parker{
		enabled: true,
		jobs:    make(map[int]*parkedJob),
		held:    make(map[int][]heldTracee),
		heldBy:  make(map[int]int),
		sem:     make(chan struct{}, parkMaxInflight),
		done:    make(chan parkResult, parkMaxInflight+1),
	}
}

// groupOf is the thread group tid belongs to, as far as the trace knows.
func (p *ptraceContext) groupOf(tid int) int {
	if tgid, ok := p.threadGroup[tid]; ok {
		return tgid
	}
	return tid
}

// groupHasParked reports whether any thread of group is parked.
func (p *ptraceContext) groupHasParked(group int) bool {
	for tid := range p.park.jobs {
		if p.groupOf(tid) == group {
			return true
		}
	}
	return false
}

// holdForParkedSibling keeps a tracee at its execve entry while a thread of
// its group is parked, and reports whether it did. The loop must not resume a
// held tracee; releaseHeld resumes it once the group's last parked thread has
// been resumed.
//
// Why: a non-leader thread's exec kills every other thread of the group and
// takes the leader's tid, and a thread in ptrace-stop is killed like any other.
// A leader parked for a hash would die under the park; the exec'd task would
// then stop under the leader's tid, and the hash's completion would resume
// THAT task out of its PTRACE_EVENT_EXEC stop, swallowing the exec. Letting the
// exec begin only after the parked threads are back makes the leader's death
// and the tid's reuse ordinary reports the loop handles.
func (p *ptraceContext) holdForParkedSibling(tid, sig int) bool {
	pk := &p.park
	if !pk.enabled {
		return false
	}
	if _, atExecEntry := p.pendingExec[tid]; !atExecEntry {
		return false
	}
	group := p.groupOf(tid)
	if !p.groupHasParked(group) {
		return false
	}
	pk.held[group] = append(pk.held[group], heldTracee{pid: tid, sig: sig})
	pk.heldBy[tid] = group
	if h := ptraceExecHeld; h != nil {
		h(tid)
	}
	return true
}

// dropHeld forgets a held tracee that is gone (exited, or its tid taken), so
// the release of its group resumes nobody under that tid.
func (p *ptraceContext) dropHeld(tid int) {
	pk := &p.park
	group, ok := pk.heldBy[tid]
	if !ok {
		return
	}
	delete(pk.heldBy, tid)
	kept := pk.held[group][:0]
	for _, h := range pk.held[group] {
		if h.pid != tid {
			kept = append(kept, h)
		}
	}
	if len(kept) == 0 {
		delete(pk.held, group)
	} else {
		pk.held[group] = kept
	}
}

// releaseHeld resumes the exec entries held for group once no thread of it
// is parked any more.
func (p *ptraceContext) releaseHeld(group int) {
	pk := &p.park
	held := pk.held[group]
	if len(held) == 0 || p.groupHasParked(group) {
		return
	}
	delete(pk.held, group)
	for _, h := range held {
		delete(pk.heldBy, h.pid)
		if err := p.resumeParked(h.pid, h.sig); err != nil {
			log.Debugf("(tracing) resuming held exec entry %d: %v", h.pid, err)
		}
	}
}

// resumeParked resumes a tracee the loop did not, after checking that nothing
// new is pending for its tid. A report that is already pending means the tid
// is not where the park left it: the task exited, or a sibling's exec took the
// tid and is now at its own stop. Resuming it would clear that stop unseen, so
// the report is queued for the loop instead and nothing is resumed.
func (p *ptraceContext) resumeParked(pid, sig int) error {
	pk := &p.park
	peek := pk.peekFn
	if peek == nil {
		peek = func(pid int) (int, unix.WaitStatus, error) {
			var st unix.WaitStatus
			n, err := p.wait4(pid, &st, unix.WALL|unix.WNOHANG)
			return n, st, err
		}
	}
	if n, st, err := peek(pid); err == nil && n == pid {
		p.markSeen(pid)
		p.stopQueue = append(p.stopQueue, stopReport{pid, st, p.lastWaitFence})
		return nil
	}
	resume1 := unix.PtraceSyscall
	if pk.resumeFn != nil {
		resume1 = pk.resumeFn
	}
	return resume1(pid, sig)
}

// tryPark holds tid at the stop it is in and runs work on a goroutine. work
// returns the function that applies its result to the record, which runs on
// the tracer thread. It reports false, having done nothing, when the hash must
// run inline: parking is off, the tid is already parked, or too many hashes
// are in flight.
func (p *ptraceContext) tryPark(tid int, work func() (apply func())) bool {
	return p.park1(tid, false, work)
}

// tryParkOwned is tryPark for a result that is applied only if the tracee is
// still the one the job was started for (see parkedJob.ownedOnly).
func (p *ptraceContext) tryParkOwned(tid int, work func() (apply func())) bool {
	return p.park1(tid, true, work)
}

func (p *ptraceContext) park1(tid int, ownedOnly bool, work func() (apply func())) bool {
	pk := &p.park
	if !pk.enabled || pk.jobs[tid] != nil {
		return false
	}
	select {
	case pk.sem <- struct{}{}:
	default:
		return false
	}
	job := &parkedJob{pid: tid, started: time.Now(), fresh: true, ownedOnly: ownedOnly}
	pk.jobs[tid] = job
	pk.inflight++
	parkedHashJobs.Add(1)
	go func() {
		var apply func()
		defer func() {
			if r := recover(); r != nil {
				log.Errorf("(tracing) parked hash for pid %d panicked: %v\n%s", tid, r, debug.Stack())
				apply = nil
			}
			pk.done <- parkResult{job: job, apply: apply, finished: time.Now()}
		}()
		apply = work()
	}()
	return true
}

// parkedNow reports whether tid was parked by the stop being handled, in
// which case the loop must not resume it and instead hands it the signal to
// resume with.
func (p *ptraceContext) parkedNow(tid, sig int) bool {
	job := p.park.jobs[tid]
	if job == nil || !job.fresh {
		return false
	}
	job.fresh = false
	job.sig = sig
	return true
}

// drainParked collects finished hashes, applies them, and resumes their
// tracees. It never blocks.
func (p *ptraceContext) drainParked() {
	if p.park.inflight == 0 {
		return
	}
	for {
		select {
		case r := <-p.park.done:
			p.finishPark(r, true)
		default:
			return
		}
	}
}

// finishPark applies one finished hash. The tracee is resumed only when it is
// still the tracee the hash was started for: if it exited while parked (a
// SIGKILL reaches a ptrace-stop), its tid was dropped from jobs by the loop
// and may already name a different task.
func (p *ptraceContext) finishPark(r parkResult, resume bool) {
	pk := &p.park
	pk.inflight--
	<-pk.sem // released on collection, so running plus uncollected hashes stay under the bound and pk.done never fills
	owned := pk.jobs[r.job.pid] == r.job
	if r.apply != nil && (owned || !r.job.ownedOnly) {
		r.apply()
	}
	if !owned {
		return
	}
	delete(pk.jobs, r.job.pid)
	if resume {
		// Only while the loop runs: a held exec released at teardown would
		// exec after the loop stopped reading, and go unrecorded. Held
		// tracees are survivors then, and killed as such.
		defer p.releaseHeld(p.groupOf(r.job.pid))
	}
	if p.stats != nil {
		p.stats.Parked++
		p.stats.ParkedNs += uint64(time.Since(r.job.started))       //nolint:gosec // a duration is not negative
		p.stats.ParkWorkNs += uint64(r.finished.Sub(r.job.started)) //nolint:gosec // a duration is not negative
		p.stats.ParkDelayNs += uint64(time.Since(r.finished))       //nolint:gosec // a duration is not negative
	}
	if !resume {
		return
	}
	if err := p.resumeParked(r.job.pid, r.job.sig); err != nil {
		log.Debugf("(tracing) resuming parked pid %d: %v", r.job.pid, err)
	}
}

// unpark forgets a parked tracee that has exited. Its hash still finishes
// (and is applied unless the job was owned-only), but nothing resumes the tid.
// Exec entries held for the group are released if it was the last one parked.
func (p *ptraceContext) unpark(tid int) {
	p.dropHeld(tid)
	if _, parked := p.park.jobs[tid]; !parked {
		return
	}
	delete(p.park.jobs, tid)
	p.releaseHeld(p.groupOf(tid))
}

// waitParked collects every outstanding hash without resuming anyone, so no
// goroutine outlives the trace and the record is complete. The tracees still
// held are the survivors the caller kills.
func (p *ptraceContext) waitParked() {
	for p.park.inflight > 0 {
		p.finishPark(<-p.park.done, false)
	}
}

// waitStopOrParked is wait4 for a tracer that may have parked tracees. With
// none parked it blocks, as it always did. With some it polls, applying
// finished hashes and resuming their tracees between looks.
func (p *ptraceContext) waitStopOrParked(status *unix.WaitStatus) (int, error) {
	for idle := 0; ; idle++ {
		p.drainParked()
		// resumeParked may have taken a report off the kernel and queued it.
		// It is served before any wait: a blocking wait4 with it unread would
		// hang if it was the only stopped tracee, or report ECHILD if it was
		// the last exit.
		if p.stopHead < len(p.stopQueue) {
			r := p.stopQueue[p.stopHead]
			p.stopHead++
			*status = r.status
			p.reportFence = r.fence
			return r.pid, nil
		}
		if len(p.park.jobs) == 0 {
			return p.waitBlocking(status)
		}
		pid, err := p.wait4(-1, status, unix.WALL|unix.WNOHANG)
		if err != nil || pid != 0 {
			p.reportFence = p.lastWaitFence
			return pid, err
		}
		// A raw nanosleep, not time.Sleep: the Go scheduler rounds an idle
		// sleep up to a millisecond of netpoll, which measured 470 us of
		// resume delay per hash. The default 50 us of timer slack is cut to
		// 1 ns for this thread, which the tracer owns (LockOSThread).
		poll := parkPollMin
		switch {
		case idle >= 128:
			poll = parkPollMax
		case idle >= 64:
			poll = parkPollMid
		}
		ts := unix.NsecToTimespec(int64(poll))
		_ = unix.Nanosleep(&ts, nil)
	}
}
