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
	ok, err := (*f)(fd)
	_ = unix.Close(fd)
	switch {
	case err != nil:
		return lineageUnknown, nil
	case ok:
		return lineageBuild, nil
	}
	return lineageForeign, nil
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
