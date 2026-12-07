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
	"bytes"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// openNameWalkGate, when set by a test, runs between openName's first reading
// of the name and its walk, where a sibling can change the cwd.
var openNameWalkGate func()

// ptraceVerifyNames switches the name verification on. Tests turn it off to
// show that the race tests can fail; production never does.
var ptraceVerifyNames = true

// Names are recorded from the kernel's side (#13423).
//
// A path the tracer reads out of the tracee's memory at syscall entry is a
// claim: the kernel reads the same bytes again, and another thread of the
// tracee can rewrite them in between. Recording the string put a file the
// kernel never touched into the signed record (219 to 732 of 1500 racing
// operations, measured on openat with an absolute path, openat with a relative
// path against a sibling chdir, and renameat2).
//
// So a name is only recorded once the kernel's own result agrees with it.
//
//   - openat: the descriptor the kernel returned is the file. The name the
//     build gave is kept when it names that file (the string equals the
//     descriptor's path, or stats to the same inode, or its parent directory
//     resolves to the descriptor's parent). When it does not, the descriptor's
//     path is recorded instead, the attempt is counted (diagnostics
//     ptraceNameRaces, coverage gap path-name-race) and an event names both.
//     A file gone by the time it is checked cannot be compared; that is counted
//     as unproven and the name kept.
//   - renameat2: recorded at the exit stop, and only if the kernel succeeded.
//     The destination must be the object that was at the source when the call
//     began (same device and inode); otherwise nothing is recorded as a
//     rename and the attempt is counted the same way.
//
// Residual: a tracee that can also retarget a symlink at the instant of the
// inode comparison can make a false name verify. The record then names a path
// that resolved to the right file when it was checked; the symlink case has
// always been "the name the build gave".

// maxNameRaceEvents bounds the events kept for name races. The counter is not
// bounded, so a tracee racing a million times cannot grow the record.
const maxNameRaceEvents = 64

func (p *ptraceContext) noteNameEvent(pid int, syscall, detail string) {
	if p.nameEvents >= maxNameRaceEvents {
		return
	}
	p.nameEvents++
	rec := p.getProcInfo(pid)
	rec.SyscallEvents = append(rec.SyscallEvents, SyscallEvent{
		Syscall:   syscall,
		Detail:    detail,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// openName returns the name an open is recorded under, or "" when it can
// give none (counted unproven). po is the entry-time view, fdLink is
// /proc/<pid>/fd/<ret>, and the tracee is stopped at the exit stop, so fdLink
// (/proc/<pid>/fd/<fd>) is the file the kernel opened unless a task sharing
// the descriptor table replaced fd since (pendingOpen.churn).
//
// po.path is in the recorded (sanitized) form readSyscallReg returns, and so
// is the name returned. In between the name is resolved and compared as the
// tracee's raw bytes, which is what the /proc links read: joined as they
// came, a non-UTF-8 cwd reached the attestation raw in front of a sanitized
// name, and a name with an escape in it named no file to compare with.
func (p *ptraceContext) openName(pid int, po pendingOpen, fd int64, fdLink string) string {
	po.path = osPath(po.path)
	return recordedPath(p.openNameRaw(pid, po, fd, fdLink))
}

// openNameRaw is openName on the tracee's raw bytes.
func (p *ptraceContext) openNameRaw(pid int, po pendingOpen, fd int64, fdLink string) string {
	if !ptraceVerifyNames {
		return resolveTraceePath(pid, po.dirfd, po.path, fdLink)
	}
	// The descriptor names the file the kernel opened only while nothing
	// else could have replaced it. The calling thread is stopped; a task
	// sharing its descriptor table is not, and a dup2 onto the new descriptor
	// (after a dup that keeps the opened file) makes the link name whatever
	// the sibling chose, the entry-time path included (third review of
	// #13462).
	//
	// Such an open used to be named from the cwd as read here, at the exit
	// stop, with nothing checking it: a CLONE_FS sibling that moved the cwd
	// after the kernel's walk had that name signed for a file in another
	// directory. The Go runtime alone makes the churn, closing a descriptor
	// it read /sys/devices/system/cpu/online through on another thread, so a
	// relative open racing a chdir was misnamed about once in 60 package
	// runs on a busy host. Nothing can name it: the cwd and the path string
	// are the tracee's to move after the kernel read them, and the
	// descriptor is the sibling's to replace with any file, the one either
	// of them names included, so even their agreement proves nothing. It is
	// counted unproven, with an event, and not recorded, as an open named
	// only by its descriptor already was (recordOpenAt).
	if po.fdChurned(fd) {
		p.namesUnproven++
		p.noteNameEvent(pid, "openat", fmt.Sprintf("unproven open: a task sharing the descriptor table replaced or freed a descriptor while the open of %q ran, so neither the descriptor nor the path names the file the kernel opened; not recorded", po.path))
		return ""
	}
	named := resolveTraceePath(pid, po.dirfd, po.path, fdLink)
	target, err := procReadlink(fdLink)
	if err != nil {
		p.namesUnproven++ // the tracee is gone: nothing to compare against
		return named
	}
	if !filepath.IsAbs(target) {
		// Not a path ("pipe:[N]", "socket:[N]", "anon_inode:..."): the kernel
		// opened an object with no name, so nothing checks the one read at
		// entry, which a sibling may have rewritten to /proc/self/fd/<pipe>
		// (eighth review of #13462). Kept as read, and counted.
		p.namesUnproven++
		return named
	}
	deleted := strings.HasSuffix(target, " (deleted)")
	if !deleted && target == named {
		return named
	}
	if deleted {
		p.namesUnproven++ // unlinked since the open: its path cannot be compared
		return named
	}
	// Every name below is walked, and the descriptor stat'ed, only once its
	// mounts are known kernel-served (#24814): a name that cannot be shown
	// to be the file falls through to the descriptor's own.
	if namesOpened(pid, fdLink, named) {
		return named
	}
	// A directory symlink in the parent (merged /usr, a symlinked workspace)
	// makes the strings differ while the file is the same. Resolved in
	// cilock's view, as namesOpened reads named.
	if dir, w := resolveForTracee(os.Getpid(), "", filepath.Dir(named)); w == walkResolved && filepath.Join(dir, filepath.Base(named)) == target {
		return named
	}
	// Walked as the kernel walks it for the tracee: /proc/self and
	// /proc/thread-self are the tracee's, not cilock's, so "/proc/self/maps"
	// and "/proc/<tgid>/maps" are one file (every Go program reads these at
	// start; a race flagged here would mark every such build tampered).
	//
	// The walk reads the cwd again, so it is not the same reading as named:
	// a sibling can move the cwd to /B before named is taken and back to /A
	// before the walk, and the walk then validates /A/f while named says
	// /B/f (seventh review of #13462). What is returned is the name that was
	// validated, never one that was not.
	if g := openNameWalkGate; g != nil {
		g()
	}
	if walked, ok := resolveAtPathRaw(pid, po.dirfd, po.path, false); ok && walked != "" {
		if walked == target {
			return walked
		}
		if namesOpened(pid, fdLink, walked) {
			return walked
		}
	}
	p.nameRaces++
	p.noteNameEvent(pid, "openat", fmt.Sprintf("name race: the path read from the tracee at syscall entry (%q, resolved to %q) is not the file the kernel opened; recorded as %q", po.path, named, target))
	return target
}

// fdRange is the descriptors, lo to hi inclusive, a dup2 or dup3 (its newfd),
// close or close_range can replace or free.
type fdRange struct{ lo, hi uint64 }

func (r fdRange) has(fd int64) bool { return fd >= 0 && uint64(fd) >= r.lo && uint64(fd) <= r.hi }

// fdArg is a descriptor argument as the kernel reads it. dup2, dup3, close
// and close_range take unsigned int descriptors, so the kernel drops a
// register's upper 32 bits: dup2(src, 1<<32|n) replaces n, and a range kept
// in all 64 bits would miss it (fourth review of #13462).
func fdArg(reg uintptr) uint64 { return uint64(uint32(reg)) } //nolint:gosec // G115: the truncation is the kernel's ABI

// maxChurnRanges bounds the ranges one pending open keeps. An open that
// blocks (a FIFO) while a sibling closes descriptors in a loop would
// otherwise grow without limit; past the bound every descriptor counts as
// one a sibling could have replaced, so the open is unproven, never trusted.
const maxChurnRanges = 64

// maxChurnBy bounds the mutations a pending write names in its note.
const maxChurnBy = 4

// allFDs is every descriptor a task can hold.
var allFDs = fdRange{lo: 0, hi: math.MaxUint32}

// addChurn records r against po, collapsing to allFDs past maxChurnRanges.
func (po *pendingOpen) addChurn(r fdRange) { po.churn = addChurnRange(po.churn, r) }

func (po pendingOpen) fdChurned(fd int64) bool { return churnHas(po.churn, fd) }

// addChurnRange adds r to c, collapsing to allFDs past maxChurnRanges. The
// collapse keeps it twice: the ranges it replaced were more than one
// mutation, and churnCount must not read them as one.
func addChurnRange(c []fdRange, r fdRange) []fdRange {
	if len(c) >= maxChurnRanges {
		return []fdRange{allFDs, allFDs}
	}
	return append(c, r)
}

// churnHas reports whether a range in c covers fd.
func churnHas(c []fdRange, fd int64) bool { return churnCount(c, fd) > 0 }

// churnCount is how many of the mutations in c cover fd.
func churnCount(c []fdRange, fd int64) int {
	n := 0
	for _, r := range c {
		if r.has(fd) {
			n++
		}
	}
	return n
}

// writeChurned reports whether the descriptor of a write-family call, pinned
// at its entry stop, could have named another file when the kernel looked it
// up (#17152). A file a userspace filesystem serves was not pinned, so any
// mutation of its number leaves the write unproven. A pinned one is checked
// at the exit stop (sameFileAtExit), and one mutation that may have run in
// between cannot defeat that check: after it frees or replaces the number,
// only another free or replacement could put the pinned file back on it, and
// that is a second mutation, with its own entry stop. Opens, dup, fcntl
// F_DUPFD, accept and the like only fill a free number, and the kernel names
// the pinned file again through one only if it opens that same inode, which
// is then the file written either way. So one mutation in flight, typically a
// sibling thread's close whose exit stop the tracer has not reached yet while
// this thread reopened the freed number (MSBuild's parallel Copy), leaves the
// write the pinned file's; two can swap the number away and back.
func (w pendingWrite) writeChurned() bool {
	allowed := 1
	if w.pin < 0 {
		allowed = 0
	}
	return churnCount(w.churn, int64(w.fd)) > allowed
}

// noteFDMutation runs at the entry stop of a dup2, dup3, close or close_range
// by tid. Until its exit stop the call may run at any moment, so every open in
// flight in a task sharing tid's descriptor table is marked: if the kernel
// hands that open a descriptor in r, the descriptor may no longer be the file
// opened by the time the exit stop reads it. A descriptor outside every such
// range cannot change: it is occupied, so only these calls can replace it,
// and a call the tracer has not yet resumed from its entry stop has not run.
// io_uring's close is not a syscall stop and is outside this, as io_uring is
// outside the ptrace backend (GapSyscallsUntraced).
func (p *ptraceContext) noteFDMutation(tid int, r fdRange) {
	if p.fdMutations == nil {
		p.fdMutations = make(map[int]fdRange)
	}
	p.fdMutations[tid] = r
	delete(p.fdMutationsResumed, tid) // at its entry stop: not yet run
	for other, w := range p.pendingWrites {
		// A write's number is known at entry: only a mutation of it can
		// redirect the write (writeChurned counts no other), and keeping the
		// rest let a busy sibling collapse the ranges to every descriptor.
		if other == tid || !r.has(int64(w.fd)) {
			continue
		}
		if shared, how := p.fdTableShared(other, tid); shared {
			w.churn = addChurnRange(w.churn, r)
			if len(w.churnBy) < maxChurnBy {
				w.churnBy = append(w.churnBy, fmt.Sprintf("task %d entered it during the write (%s)", tid, how))
			}
			p.pendingWrites[other] = w
		}
	}
	for other := range p.pendingPasses {
		if other != tid && p.sharesFDTable(other, tid) {
			p.pendingPasses[other] = true
		}
	}
	for other, po := range p.pendingOpens {
		if other != tid && p.sharesFDTable(other, tid) {
			po.addChurn(r)
			p.pendingOpens[other] = po
		}
	}
	p.noteDirReadChurn(tid, r)
}

// fdMutationsInFlight is, for an open entering in tid, the descriptor
// mutations already entered and not yet left by tasks sharing its table: one
// of them can run after the open installs its descriptor. One that has
// settled (fdMutationSettled) ran before this entry stop and cannot.
func (p *ptraceContext) fdMutationsInFlight(tid int) []fdRange {
	var po pendingOpen
	for _, other := range p.sortedFDMutationTasks() {
		if other != tid && !p.fdMutationSettled(other) && p.sharesFDTable(tid, other) {
			po.addChurn(p.fdMutations[other]) // the same bound as later additions
		}
	}
	return po.churn
}

// fdMutationsOf is fdMutationsInFlight for a call whose descriptor is
// known at entry: only the mutations that cover fd, bounded the same way,
// and who made each, for the note an unproven write leaves. A mutation that
// has settled (fdMutationSettled) is left out: it ran before this entry stop,
// so the descriptor pinned now is already what it left.
func (p *ptraceContext) fdMutationsOf(tid, fd int) (churn []fdRange, by []string) {
	for _, other := range p.sortedFDMutationTasks() {
		r := p.fdMutations[other]
		if other == tid || !r.has(int64(fd)) || p.fdMutationSettled(other) {
			continue
		}
		if shared, how := p.fdTableShared(tid, other); shared {
			churn = addChurnRange(churn, r)
			if len(by) < maxChurnBy {
				by = append(by, fmt.Sprintf("task %d had it in flight when the write began (%s)", other, how))
			}
		}
	}
	return churn, by
}

// sortedFDMutationTasks is the tasks with a descriptor mutation in flight, in
// task id order. The bounded ranges and the named tasks of a note are attested
// evidence, so the same mutations must give the same words and ranges: a map's
// iteration order is random, and once more than maxChurnBy or maxChurnRanges
// tasks match, which ones are kept depends on it.
func (p *ptraceContext) sortedFDMutationTasks() []int {
	return slices.Sorted(maps.Keys(p.fdMutations))
}

// noteResumed records that the tracer resumed tid from a stop. Resumed from
// the entry stop of a descriptor mutation, the call may now run.
func (p *ptraceContext) noteResumed(tid int) {
	if _, ok := p.fdMutations[tid]; !ok {
		return
	}
	if p.fdMutationsResumed == nil {
		p.fdMutationsResumed = make(map[int]bool)
	}
	p.fdMutationsResumed[tid] = true
}

// fdMutationSettled reports whether tid's descriptor mutation, whose entry
// stop the tracer saw and resumed, has finished although its exit stop is not
// handled yet. Under PTRACE_SYSCALL a task resumed from a syscall-entry-stop
// stops next at that syscall's exit stop, at a signal-delivery or group stop
// on the way back to user space, or at PTRACE_EVENT_EXIT: each after the
// kernel has run (or abandoned) the call, and dup2, dup3, close and
// close_range change the table before any of them, and none of the four is
// restarted after a signal (close turns ERESTARTSYS into EINTR). ptrace_resume
// wakes the task before it returns, so a task in a stop now is in a later
// one. A task in a stop leaves it only when this tracer resumes it, or dead,
// and its next call has its own entry stop. So a resumed mutation whose task
// is stopped or dead can change no descriptor any more: it ran before the
// caller's entry stop (an open's or a write's), and what the caller pins and
// the kernel installs come after it. A busy tracer reaches those exit stops
// late: on a two-core runner (merge queue run 43383279777) two closes of a Go
// compile's descriptor 7, already run, since 7 was free for the compile to
// open _pkg_.a on, were counted against every write to it. A mutation the
// tracer has not resumed (parked at its entry stop) is never settled.
func (p *ptraceContext) fdMutationSettled(tid int) bool {
	return p.fdMutationsResumed[tid] && taskHalted(tid)
}

// taskHalted reports whether /proc/<tid>/stat names task tid in a stop (t
// or T) or dead (Z or X). Anything else is false: a running or sleeping task,
// and a stat that cannot be read (a /proc of another PID namespace has no
// such entry, or another task's), whose task may still be in the call. A
// variable for tests.
var taskHalted = func(tid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", tid))
	if err != nil {
		return false
	}
	// "pid (comm) S ...": comm may hold spaces and parentheses, so the
	// state follows the last ')'.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) || !bytes.HasPrefix(b, []byte(strconv.Itoa(tid)+" (")) {
		return false
	}
	switch b[i+2] {
	case 't', 'T', 'Z', 'X':
		return true
	}
	return false
}

// sharesFDTable reports whether tasks a and b use one descriptor table:
// threads of one process do, and so does a clone with CLONE_FILES, which
// kcmp(KCMP_FILES) tells. A kcmp that fails is taken as shared.
func (p *ptraceContext) sharesFDTable(a, b int) bool {
	shared, _ := p.fdTableShared(a, b)
	return shared
}

// fdTableShared is sharesFDTable with how it decided, for a note.
func (p *ptraceContext) fdTableShared(a, b int) (bool, string) {
	if ga, ok := p.threadGroup[a]; ok {
		if gb, ok := p.threadGroup[b]; ok && ga == gb {
			return true, fmt.Sprintf("thread group %d", ga)
		}
	}
	const kcmpFiles = 2
	r, _, e := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), kcmpFiles, 0, 0, 0)
	if e != 0 {
		return true, fmt.Sprintf("kcmp failed (%v), taken as shared", e)
	}
	return r == 0, "kcmp"
}

// pendingPathOp is a rename, link or unlink held from its entry stop to its exit
// stop, where it is recorded only if the kernel performed it, under the names
// read and resolved for the tracee at entry.
//
// Those names are recorded but not proven. The kernel reads the argument
// again after the tracer does, and nothing the tracer can observe rules out
// a rewrite in between: another thread, a CLONE_VM child, a MAP_SHARED page
// written from another process, or a CLONE_FS sibling changing the cwd under
// a relative path (reviews of #13462). Every one is counted in
// path-name-unproven. The eBPF backend, which reads the kernel's own
// identity, is the proof path (docs/design/planned/trace-file-op-name-contract.md).
type pendingPathOp struct {
	syscall        string
	absOld, absNew string // resolved at entry
	rawNew         string // the destination as the tracee gave it
	newDirFD       int32
}

// keepPathOp files op for pid until its exit stop.
func (p *ptraceContext) keepPathOp(pid int, op pendingPathOp) {
	if p.pendingPathOps == nil {
		p.pendingPathOps = make(map[int]pendingPathOp)
	}
	p.pendingPathOps[pid] = op
}

// keepRename remembers a rename until its exit stop says whether it worked.
func (p *ptraceContext) keepRename(pid int, absOld string, newDirfd int32, rawNew, absNew string) {
	p.keepPathOp(pid, pendingPathOp{syscall: "rename", absOld: absOld, absNew: absNew, rawNew: rawNew, newDirFD: newDirfd})
}

// keepDelete remembers an unlink or rmdir until its exit stop.
func (p *ptraceContext) keepDelete(pid int, abs string) {
	p.keepPathOp(pid, pendingPathOp{syscall: "unlink", absOld: abs})
}

// handlePathOpExit records a rename, link or unlink at its exit stop. A call the
// kernel refused records nothing. One it performed is recorded under the
// names read at entry, and counted unproven (#13423).
func (p *ptraceContext) handlePathOpExit(pid int, regs unix.PtraceRegs) {
	op, ok := p.pendingPathOps[pid]
	if !ok {
		return
	}
	delete(p.pendingPathOps, pid)
	if getSyscallReturn(regs) < 0 {
		return
	}
	procInfo := p.getProcInfo(pid)
	if op.syscall == "mkdir" {
		p.recordDirCreate(procInfo, op.absOld)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	p.ensureFileOps(procInfo)
	switch op.syscall {
	case "rename", "link":
		absNew := op.absNew
		// Resolve again now that the destination exists: its parent may have
		// been created by the same build after the entry read.
		if r, ok := resolveAtPath(pid, op.newDirFD, op.rawNew, false); ok && r != "" {
			absNew = r
		}
		if ptraceVerifyNames {
			p.namesUnproven++
		}
		if op.syscall == "link" {
			// A new name for content, not a move: the source keeps its
			// name, so this is a write of absNew with no byte count (#15629).
			// link(2) and linkat(2) without AT_SYMLINK_FOLLOW do not follow
			// a symlink source, so the new name can be a symlink: that is a
			// name, not content, and recording it would have the product
			// hash follow it to a file the build never wrote.
			if !linkedRegularFile(pid, osPath(absNew)) {
				return
			}
			recordWriteOnce(procInfo.FileOps, absNew, fileID{})
			return
		}
		procInfo.FileOps.Renames = append(procInfo.FileOps.Renames, FileRename{OldPath: op.absOld, NewPath: absNew, Timestamp: now})
	case "unlink":
		if ptraceVerifyNames {
			p.namesUnproven++
		}
		procInfo.FileOps.Deletes = append(procInfo.FileOps.Deletes, FileDelete{Path: op.absOld, Timestamp: now})
	}
}

// recordDirCreate files a mkdir the kernel completed, by name and place in the
// trace's order, with no identity. A stat of the name after the syscall names
// whatever is there by then: a process outside the trace can rename another
// directory over the new one first, and the record would carry that
// directory's dev and ino as the one mkdir made. ptrace has no proof of the
// created object, so a reader cannot bind a later open to this mkdir.
func (p *ptraceContext) recordDirCreate(procInfo *ProcessInfo, abs string) {
	if ptraceVerifyNames {
		p.namesUnproven++
	}
	p.openSeq++
	procInfo.DirCreates = append(procInfo.DirCreates, DirCreate{Path: abs, Seq: p.openSeq})
}

// linkedRegularFile reports whether a link's new name, seen from the tracee's
// filesystem without following it, may be a regular file. A name already gone
// (a temporary linked and unlinked) is kept: the product walk finds nothing
// there and records nothing. A name that is a symlink, device, FIFO or
// directory is not content the build produced, and neither is one whose type
// could not be read (EACCES, EIO): the link's name is already counted
// unproven, so refusing it leaves a gap rather than a write.
//
// The name is walked as the stop thread walks every name (walkTraceeName),
// so nothing on a userspace-served mount is looked up or stat'ed (#24814).
// One on such a mount, or under a root that cannot be decided, is refused
// the same way: a gap, never a write. A tracee whose view cannot be
// reproduced (its own root) is walked through its root, as before, once that
// root is decided kernel-served.
func linkedRegularFile(pid int, abs string) bool {
	view, ok := traceeView(pid)
	if !ok {
		root := fmt.Sprintf("/proc/%d/root", pid)
		pin, ok, served := pinKernelServed(pid, root)
		if !ok || served {
			return false
		}
		_ = unix.Close(pin)
		view = root
	}
	dir, base := filepath.Split(abs)
	if base == "" || base == "." || base == ".." {
		return false // a directory
	}
	// The parent walk fails for more than absence (a link loop, an
	// unreadable link), and a name whose type was not read is never taken
	// for a regular file: any such failure is refused. Only a lookup's
	// ENOENT or ENOTDIR (step's walkFailed), in the parent walk or at the
	// last step, means a gone name: a parent removed since the linkat
	// (#25315) is a vanished leaf.
	_, pin, w, gone := walkTraceeNameGone(pid, view, dir, true)
	if w != walkResolved {
		return w == walkFailed && gone
	}
	parent := &traceeWalk{dirs: []int{pin}}
	defer parent.close()
	fd, w := parent.step(pid, base)
	switch w {
	case walkFailed:
		return true
	case walkUnnameable:
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	mode, err := fdMode(fd)
	return err == nil && mode == unix.S_IFREG
}

// namesOpened reports whether name, as the record is read (cilock's view:
// its mounts, its root, its own procfs self), reaches the file the
// descriptor link fdLink of tracee pid names. That is the reading the plain
// stat of name made; a name that reaches the file only through the tracee's
// namespace or its self names another file for the record's reader. The
// descriptor is pinned once its mount is decided kernel-served and the name
// is walked one decided component at a time, so neither asks a userspace
// server anything (#24814); a name or a descriptor on such a mount, or one
// that cannot be decided, is not shown to name the file.
func namesOpened(pid int, fdLink, name string) bool {
	pin, ok, served := pinKernelServed(pid, fdLink)
	if !ok || served {
		return false
	}
	defer func() { _ = unix.Close(pin) }()
	have, ok := fdObject(pin)
	if !ok {
		return false
	}
	_, walked, w := walkTraceeName(os.Getpid(), "", name, true)
	if w != walkResolved {
		return false
	}
	defer func() { _ = unix.Close(walked) }()
	got, ok := fdObject(walked)
	return ok && got.dev == have.dev && got.ino == have.ino
}
