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
	"errors"
	"io/fs"
	"math/bits"
	"sync"

	"golang.org/x/sys/unix"
)

// Lineage reports whether the task behind pidfd was forked, at any depth,
// from the build (the eBPF tracer's task_storage.lineage, which the kernel
// sets at fork before the child runs). false with a nil error: the task is
// not of the build's lineage. An error: it could not be read, which is no
// answer either way.
type Lineage func(pidfd int) (bool, error)

// SetBuildLineage installs the build's fork-lineage source. The gate then
// admits a sender by descent rather than by process group, so a build
// process that called setsid or setpgid stays the build's, and a process
// that joined the build's group without descending from it does not
// become it. Call it before the build starts; nil removes it.
func (h *Handler) SetBuildLineage(f Lineage) {
	if f == nil {
		h.lineage.Store(nil)
		return
	}
	h.lineage.Store(&f)
}

type lineageVerdict int

const (
	lineageUnknown lineageVerdict = iota // no source, or it could not answer
	lineageBuild                         // the sender descends from the build
	lineageForeign                       // the sender does not
)

// lineageOf asks the lineage sources about the sender pid. Under the ptrace
// tracer every build process is traced, from its fork, by the cilock thread
// that traces the leader (buildTracer); under the eBPF tracer the kernel
// marks each fork of the build (SetBuildLineage). Either binds the answer to
// the task, not its pid number: a permission event's sender is blocked in
// open(2) and cannot exit, and the pidfd taken here names the task until it
// is closed. errSenderGone: the sender has exited, and the caller holds a
// close-write for the close record.
func (h *Handler) lineageOf(pid int) (lineageVerdict, error) {
	if t := h.buildTracer.Load(); t > 0 {
		read := h.readTracerPid
		if read == nil {
			read = procTracerPid
		}
		tp, err := read(pid)
		switch {
		case err == nil && int64(tp) == t:
			return lineageBuild, nil
		case err == nil:
			// Traced by no one, or by another tracer: the ptrace tracer
			// attaches every build fork before it runs, so not the build's.
			return lineageForeign, nil
		case errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH):
			return lineageUnknown, errSenderGone
		}
	}
	f := h.lineage.Load()
	if f == nil {
		return lineageUnknown, nil
	}
	open := h.pidfdOpen
	if open == nil {
		open = unix.PidfdOpen
	}
	fd, err := open(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return lineageUnknown, errSenderGone
	}
	if err != nil {
		return lineageUnknown, nil
	}
	key, cacheable := h.lineageSeen.keyOf(fd)
	if cacheable {
		if ok, hit := h.lineageSeen.get(key); hit {
			_ = unix.Close(fd)
			if ok {
				return lineageBuild, nil
			}
			return lineageForeign, nil
		}
	}
	ok, err := (*f)(fd)
	_ = unix.Close(fd)
	switch {
	case err != nil:
		return lineageUnknown, nil
	case ok:
		if cacheable {
			h.lineageSeen.put(key, true)
		}
		return lineageBuild, nil
	}
	if cacheable {
		h.lineageSeen.put(key, false)
	}
	return lineageForeign, nil
}

// pidfsMagic is the filesystem a pidfd lives on from Linux 6.9 (pidfs).
const pidfsMagic = 0x50494446

// maxLineageCache bounds the cache; past it every task is looked up.
const maxLineageCache = 1 << 16

// lineageCache holds the lineage source's answer per task. The fork hook sets
// a task's lineage before the task runs and nothing changes it after, so one
// answer per task is the answer for its whole life. The key is the pidfd's
// inode on pidfs, which names one struct pid and is never handed to another
// (a 64-bit counter); a pid number is no key, being reused. A kernel whose
// pidfds are not on pidfs (before 6.9: one shared anon inode) caches
// nothing, and every event is looked up as before.
type lineageCache struct {
	mu     sync.Mutex
	pidfs  int8 // 0 unknown, 1 pidfs, -1 not
	answer map[uint64]bool
}

// keyOf names the task behind pidfd, when its inode can.
func (c *lineageCache) keyOf(fd int) (uint64, bool) {
	c.mu.Lock()
	known := c.pidfs
	c.mu.Unlock()
	if known == 0 {
		var fs unix.Statfs_t
		known = -1
		if unix.Fstatfs(fd, &fs) == nil && int64(fs.Type) == pidfsMagic { //nolint:unconvert // Statfs_t.Type width differs across GOARCH
			known = 1
		}
		c.mu.Lock()
		c.pidfs = known
		c.mu.Unlock()
	}
	if known < 0 || bits.UintSize != 64 {
		return 0, false // a 32-bit pidfs inode number can repeat
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Ino == 0 {
		return 0, false
	}
	return st.Ino, true
}

func (c *lineageCache) get(key uint64) (ok, hit bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ok, hit = c.answer[key]
	return ok, hit
}

func (c *lineageCache) put(key uint64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.answer == nil {
		c.answer = make(map[uint64]bool)
	}
	if len(c.answer) >= maxLineageCache {
		return
	}
	c.answer[key] = ok
}

// errSenderGone is the gate's pidErr for a sender that exited before its
// event was read, as getpgid's ESRCH is.
var errSenderGone = unix.ESRCH

// senderNotBuild is the build-scope gate: whether the sender of an event is
// not shown to be the build's, and, when that is because it could not be
// read, why (pidErr routes a close-write to the exited-close path).
//
// A lineage answer decides. Without one the process-group gate decides as
// before, and a live sender it puts outside the group is counted
// (LineageUndecided): it may be a build child that called setsid.
func (h *Handler) senderNotBuild(pid int) (notBuild bool, pidErr error) {
	pgid := h.buildPgid.Load()
	v, err := h.lineageOf(pid)
	if err != nil {
		return true, err
	}
	// The pre-start counters describe the window before SetBuildPgid
	// whichever rule placed its events; a lineage answer places them there
	// too (preStartNotBuild counts its own).
	preStart := pgid <= 0 && h.scopeBeforeStart && v != lineageUnknown
	if preStart {
		h.stats.PreStartEvents.Add(1)
	}
	switch v {
	case lineageBuild:
		h.stats.LineageAdmitted.Add(1)
		if preStart {
			h.stats.PreStartBuild.Add(1)
		}
		return false, nil
	case lineageForeign:
		h.stats.LineageRejected.Add(1)
		if pgid > 0 {
			if g, err := unix.Getpgid(pid); err == nil && int64(g) == pgid {
				h.stats.LineageDisputed.Add(1)
			}
		}
		return true, nil
	}
	if pgid <= 0 {
		if h.scopeBeforeStart {
			return h.preStartNotBuild(pid)
		}
		return false, nil
	}
	openerPgid, err := unix.Getpgid(pid)
	if err != nil {
		return true, err
	}
	if int64(openerPgid) != pgid {
		h.stats.LineageUndecided.Add(1)
		return true, nil
	}
	// The leader check comes after getpgid: a leader still running now held
	// the number when getpgid read it (#15879).
	switch h.buildGroupState(pid) {
	case groupGone:
		// The leader exited: possibly a zombie cilock has not reaped yet,
		// still holding the number, and this the build's own last close.
		// Not provable here, so the close is held as an exited close
		// (errLeaderExited routes it to noteExitedClose), decided from the
		// close record or counted unattributed; never dropped uncounted
		// (Codex r8, #15886).
		return true, errLeaderExited
	case groupUnbound:
		h.stats.PgidLeaderUnbound.Add(1)
		return true, nil
	}
	return false, nil
}
