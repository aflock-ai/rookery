// Copyright 2026 TestifySec, Inc.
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

//go:build darwin

package commandrun

import (
	"errors"
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// forkWatch reads the kernel facts of the root's process group when a member
// FORKS, instead of only when a report about the new process arrives (#13320).
//
// The report channel is late by construction: the kernel hands the report to
// logd, logd to `log stream`, `log stream` to a pipe, and only then does
// record() poll the pid. On a starved host that chain takes longer than a
// short-lived child lives. A shell has run and reaped /usr/bin/true long before
// its exec report is read, the poll finds nothing, and the child is unproven:
// declared in coverage (processes-unproven), but missing from the tree.
// EVFILT_PROC NOTE_FORK comes straight from the kernel to this process, with
// no daemon in between, so the group scan it triggers usually finds the child
// while it is still alive or an unreaped zombie.
//
// The watch admits nothing by itself. It records the facts pollProcFacts would
// have read (ppid, pgid, start time), from the same kinfo_proc, and record()
// uses them only when a report for that pid arrives and the live poll fails.
// Membership is still decided by resolveTreeMembers' parent chain, so a
// stranger that setpgids into the root's group is still group-only. It
// narrows the window and does not close it: a child forked and reaped before
// the scan runs is still unproven and still counted.
type forkWatch struct {
	kq      int
	stopped chan struct{}
}

// forkWatchWake is the EVFILT_USER ident stop() triggers to end the loop.
const forkWatchWake = 1

// forkWatchMaxRescans bounds the rescans after one wake-up. Each rescan only
// runs when the previous one registered a new process (whose children may
// have been forked before the registration), so a finite group ends it early.
const forkWatchMaxRescans = 8

// incarnation names one process: a pid plus its kernel start time.
type incarnation struct {
	pid       int
	startSec  int64
	startUsec int32
}

// startForkWatchLocked begins watching the root and its process group. Caller
// holds s.mu; the watch's first scan waits for it. A failure is logged and the
// run continues without the watch: the report path still polls every pid,
// which is exactly the behavior before the watch existed.
func (s *sandboxSession) startForkWatchLocked(rootPid, rootPgid int) {
	if rootPgid <= 0 || s.forkWatch != nil {
		return
	}
	kq, err := unix.Kqueue()
	if err != nil {
		log.Debugf("(sandbox-trace) fork watch unavailable: kqueue: %v", err)
		return
	}
	unix.CloseOnExec(kq)
	wake := unix.Kevent_t{Ident: forkWatchWake, Filter: unix.EVFILT_USER, Flags: unix.EV_ADD | unix.EV_CLEAR}
	if _, err := unix.Kevent(kq, []unix.Kevent_t{wake}, nil, nil); err != nil {
		_ = unix.Close(kq)
		log.Debugf("(sandbox-trace) fork watch unavailable: wake event: %v", err)
		return
	}
	w := &forkWatch{kq: kq, stopped: make(chan struct{})}
	if s.prefetched == nil {
		s.prefetched = make(map[int]procFacts, 64)
	}
	s.forkWatch = w
	go w.run(s, rootPid, rootPgid)
}

// stopForkWatch ends the watch and waits for its goroutine. Safe to call when
// the watch never started, and twice.
func (s *sandboxSession) stopForkWatch() {
	s.mu.Lock()
	w := s.forkWatch
	s.forkWatch = nil
	s.mu.Unlock()
	if w == nil {
		return
	}
	// The kqueue is closed HERE, once the loop is known to be done, never by
	// the loop itself: a descriptor closed early can be reused by the next
	// session's kqueue, and the trigger below would then stop that watch.
	select {
	case <-w.stopped:
	default:
		trigger := unix.Kevent_t{Ident: forkWatchWake, Filter: unix.EVFILT_USER, Fflags: unix.NOTE_TRIGGER}
		if _, err := unix.Kevent(w.kq, []unix.Kevent_t{trigger}, nil, nil); err != nil {
			// The loop never sees the trigger and keeps the descriptor; it
			// ends with the process. Waiting here would hang shutdown.
			log.Debugf("(sandbox-trace) fork watch stop: %v", err)
			return
		}
		<-w.stopped
	}
	_ = unix.Close(w.kq)
}

func (w *forkWatch) run(s *sandboxSession, rootPid, rootPgid int) {
	defer close(w.stopped)
	watched := make(map[incarnation]bool, 64)
	// The root first, then whatever it already forked between Start and now
	// that is still alive. A root that is already a zombie cannot be watched
	// (ESRCH); the scan still records what is left of its group.
	w.register(rootPid)
	w.scan(s, rootPgid, watched)
	events := make([]unix.Kevent_t, 64)
	for {
		n, err := unix.Kevent(w.kq, nil, events, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			log.Debugf("(sandbox-trace) fork watch ended: %v", err)
			return
		}
		forked := false
		for _, ev := range events[:n] {
			if ev.Filter == unix.EVFILT_USER {
				return
			}
			if ev.Fflags&unix.NOTE_FORK != 0 {
				forked = true
			}
		}
		if forked {
			w.scan(s, rootPgid, watched)
		}
	}
}

// register asks for NOTE_FORK on pid. A pid that is already gone (ESRCH) is
// simply not watched; its children, if any, fall back to the report path.
func (w *forkWatch) register(pid int) bool {
	ev := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_CLEAR, Fflags: unix.NOTE_FORK}
	_, err := unix.Kevent(w.kq, []unix.Kevent_t{ev}, nil, nil)
	return err == nil
}

// scan reads the root's process group, keeps the facts of every member it has
// not seen before for record(), and watches it. A newly watched member may have
// forked before it was registered, so a scan that registered one is repeated,
// up to forkWatchMaxRescans times. Members already seen are skipped, so the
// lock the reader also needs is taken only for what is new.
func (w *forkWatch) scan(s *sandboxSession, pgid int, watched map[incarnation]bool) {
	for i := 0; i < forkWatchMaxRescans; i++ {
		kps, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pgid)
		if err != nil {
			return
		}
		found := make(map[int]procFacts)
		registered := false
		for i := range kps {
			f := factsOfKinfo(&kps[i])
			pid := int(kps[i].Proc.P_pid)
			key := incarnation{pid: pid, startSec: f.startSec, startUsec: f.startUsec}
			if watched[key] {
				continue
			}
			watched[key] = true
			found[pid] = f
			if w.register(pid) {
				registered = true
			}
		}
		if len(found) > 0 {
			s.notePrefetched(found)
		}
		if !registered {
			return
		}
	}
}

// notePrefetched files facts read at fork time. The newest incarnation of a
// pid wins: an older one is a process that has exited, and the pid-counter
// watch refuses any run long enough for the counter to wrap onto it.
func (s *sandboxSession) notePrefetched(found map[int]procFacts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prefetched == nil {
		return
	}
	for pid, f := range found {
		s.prefetched[pid] = f
	}
}

// factsAtFirstSighting decides a pid's facts when its first report arrives.
// Caller holds s.mu.
//
// The live poll answers when it can, as it always has. When the pid is gone,
// the facts the fork watch read are used, but only for a report that cannot
// predate that process (its timestamp is no earlier than the start time).
// When the pid is live but names a different incarnation than the one the
// watch saw, the report could be from either process, so neither is proven:
// the pid is poisoned to unproven and counted as reused, the same outcome
// reconcileFacts gives a recycle seen on a later report.
func (s *sandboxSession) factsAtFirstSighting(ev sandboxEvent) procFacts {
	live := pollProcFacts(ev.pid)
	forked, have := s.prefetched[ev.pid]
	if !have || !forked.ok {
		return live
	}
	if live.ok {
		if samePidIncarnation(forked, live) {
			return live
		}
		s.pidReuse++
		return procFacts{}
	}
	at, ok := reportTime(ev.timestamp)
	if !ok || at.Before(time.Unix(forked.startSec, int64(forked.startUsec)*int64(time.Microsecond))) {
		return live
	}
	return forked
}
