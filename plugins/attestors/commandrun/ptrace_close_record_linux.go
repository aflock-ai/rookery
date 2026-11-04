// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"fmt"
	"math"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// maxPtraceCloseRecords caps the ptrace close record. Past it an entry is
// dropped and counted, and the verdict then admits no exited close at all.
const maxPtraceCloseRecords = 1 << 16

type ptraceCloseKey struct {
	dev, ino uint64
	tgid     int
}

// ptraceCloseRecord is the ptrace tracer's close record, the closeRecorder
// exitedCloserVerdict reads for a close-write whose closer had exited by the
// time the fanotify handler read it. The eBPF tracer records every __fput;
// ptrace sees no close at all. An entry (file, tgid) says the build's process
// tgid held the file open to write at some point the tracer saw: an open
// with write intent it made, its exec stop (the descriptors it inherited),
// or its PTRACE_EVENT_EXIT stop, which do_exit reaches before it closes the
// task's files. A close-write the kernel reports in tgid's name of a file
// tgid held to write is tgid's own last release of it. The exit stop alone
// is not enough: a program that closes its output itself (coreutils'
// close_stdout) has closed it before the stop.
//
// It records the build's closers only (Other is never set): ptrace sees no
// process outside the trace. An entry names a pid, and a pid outlives its
// process: after a tracee is reaped another process may be given its number,
// write the same file and exit before the handler reads that close. The pid
// allocator gives no count to bound that by (a fork refused after alloc_pid
// burns a number and is counted nowhere), so the record bounds it by the
// fanotify queue instead. Every close-write the kernel queues in a number's
// name before the tracer's wait frees that number was queued before any
// process given the number afterwards could queue one. Before every wait that
// can reap, the tracer reads the handler's fence (fanotify.Handler.
// QueuedThrough): a read sequence number at or above every event queued so
// far, and below every event queued later. A reaped number is recorded with
// the fence its reaping wait read first, and a close-write in its name read
// past that fence is not the build's (NumberHeld), whatever the record holds;
// nor is one read at or below the fence read when the number's tracee was
// first seen, which may be a previous holder's. A wait whose fence could not
// be read records the number as freed before every event.
type ptraceCloseRecord struct {
	mu       sync.Mutex
	seen     map[ptraceCloseKey]struct{}
	limit    int
	overflow uint64
	// fence reads the handler's fence for a number about to be freed, and
	// seenFence its upper fence for a first sighting; nil records every
	// reaped number as freed before every event, and every sighting as
	// after every event.
	fence     func(wait time.Duration) (uint64, bool)
	seenFence func() (uint64, bool)
	// keyed counts the record's entries by thread group: a number that keys
	// none has no close the free fence's precision can matter to.
	keyed map[int]int
	// freed is the fence each reaped number was freed after, the first time
	// it was reaped; born the fence read once its first task was seen.
	freed, born map[int]uint64
}

func newPtraceCloseRecord(limit int, fence func(time.Duration) (uint64, bool), seenFence func() (uint64, bool)) *ptraceCloseRecord {
	if limit <= 0 {
		limit = maxPtraceCloseRecords
	}
	return &ptraceCloseRecord{seen: make(map[ptraceCloseKey]struct{}), limit: limit, fence: fence, seenFence: seenFence,
		freed: make(map[int]uint64), born: make(map[int]uint64), keyed: make(map[int]int)}
}

// waitFence is the fence read before a wait that can reap: every close-write
// queued before the wait has a read sequence at or below it. 0 when it cannot
// be read, which no event's sequence is at or below.
//
// For a wait on one tid whose thread group the record names, it first lets
// the handler empty its queue (freeFenceWait), so the closes that group's
// exit queued are below the fence and decided from the record. Any other
// wait reads it at once: a number the record does not name has no close the
// fence's precision decides, and a later holder's closes are above it
// either way.
func (r *ptraceCloseRecord) waitFence(tid int) uint64 {
	if r == nil || r.fence == nil {
		return 0
	}
	wait := time.Duration(0)
	if tid > 0 && r.keys(tid) {
		wait = freeFenceWait
	}
	f, ok := r.fence(wait)
	if !ok {
		return 0
	}
	return f
}

// freeFenceWait bounds how long a reaping wait lets the handler empty its
// queue first (fanotify.Handler.ReadThrough).
const freeFenceWait = 2 * time.Millisecond

// keys reports whether the record names tgid.
func (r *ptraceCloseRecord) keys(tgid int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keyed[tgid] > 0
}

// noteSeen records the fence once tid's task is known to exist. Unreadable,
// it is the highest sequence, so no close in the number's name is taken as
// the task's: below a fence that cannot be read may lie a previous holder's.
func (r *ptraceCloseRecord) noteSeen(tid int) {
	if r == nil {
		return
	}
	f, ok := uint64(0), false
	if r.seenFence != nil {
		f, ok = r.seenFence()
	}
	if !ok {
		f = math.MaxUint64
	}
	r.noteBorn(tid, f)
}

// noteFreed records that tid's number was freed by a wait whose fence was
// fence. The first free is kept: a close-write in the number's name read past
// it may be any later holder's.
func (r *ptraceCloseRecord) noteFreed(tid int, fence uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.freed[tid]; !ok {
		r.freed[tid] = fence
	}
}

// noteBorn records the fence read once tid's task was known to exist: a
// close-write in its number's name read at or below it may be a previous
// holder's. The first is kept.
func (r *ptraceCloseRecord) noteBorn(tid int, fence uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.born[tid]; !ok {
		r.born[tid] = fence
	}
}

// NumberHeld reports whether a close-write in pid's name read at seq was made
// while the number named the task the record knows: after the fence its task
// was seen to exist by (a number the trace never saw is held by no tracee),
// and, when the trace freed it, at or below the fence of the wait that did.
func (r *ptraceCloseRecord) NumberHeld(pid int, seq uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	born, seen := r.born[pid]
	if !seen || seq <= born {
		return false
	}
	freed, gone := r.freed[pid]
	return !gone || seq <= freed
}

func (r *ptraceCloseRecord) noteFile(dev, ino uint64, tgid int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := ptraceCloseKey{dev, ino, tgid}
	if _, ok := r.seen[k]; ok {
		return
	}
	if len(r.seen) >= r.limit {
		r.overflow++
		return
	}
	r.seen[k] = struct{}{}
	r.keyed[tgid]++
}

// noteExit records the regular files tid holds open to write, under tgid.
// tid is at its PTRACE_EVENT_EXIT stop. The write bit is read from the
// /proc/<tid>/fd link's own mode, which the kernel sets from the open file's
// f_mode, so a file held only to read is never taken. A descriptor table
// that cannot be read is counted as an overflow: a close it would have
// shown may now be missing.
func (r *ptraceCloseRecord) noteExit(tid, tgid int) { // the descriptor table at a stop
	dir := fmt.Sprintf("/proc/%d/fd", tid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		r.mu.Lock()
		r.overflow++
		r.mu.Unlock()
		return
	}
	for _, e := range ents {
		link := dir + "/" + e.Name()
		var lst syscall.Stat_t
		if syscall.Lstat(link, &lst) != nil || lst.Mode&syscall.S_IWUSR == 0 {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat(link, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			continue
		}
		r.noteFile(uint64(st.Dev), st.Ino, tgid) //nolint:unconvert // Stat_t field widths differ across GOARCH
	}
}

// Lookup reports whether tgid held the file to write when it exited.
func (r *ptraceCloseRecord) Lookup(dev, ino uint64, tgid int) (ebpf.CloserSeen, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[ptraceCloseKey{dev, ino, tgid}]; ok {
		return ebpf.CloserSeen{Build: true}, true, nil
	}
	return ebpf.CloserSeen{}, false, nil
}

// Overflowed counts entries the record could not hold.
func (r *ptraceCloseRecord) Overflowed() (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.overflow, nil
}

// Close releases nothing: the record is memory only.
func (r *ptraceCloseRecord) Close() {}

// tgidOf is the thread group the tracer filed tid under, tid itself when it
// filed none.
func (p *ptraceContext) tgidOf(tid int) int {
	if g, ok := p.threadGroup[tid]; ok {
		return g
	}
	return tid
}

// noteHeldAtStop records, at an exec or exit stop, the files tid holds open
// to write.
func (p *ptraceContext) noteHeldAtStop(tid int) {
	if p.closeRecord != nil {
		p.closeRecord.noteExit(tid, p.tgidOf(tid))
	}
}

// noteHeldToWrite records the file a write-intent open of tid's just
// returned, through the tracer's pin on it.
func (p *ptraceContext) noteHeldToWrite(tid, pin int) {
	if p.closeRecord == nil {
		return
	}
	var st syscall.Stat_t
	if syscall.Fstat(pin, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return
	}
	p.closeRecord.noteFile(uint64(st.Dev), st.Ino, p.tgidOf(tid)) //nolint:unconvert // Stat_t field widths differ across GOARCH
}
