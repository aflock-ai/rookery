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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Lookups under ptrace (docs/design/planned/tracer-probes-listings.md): the
// names a tracee asked about without opening (stat, access, readlink) and the
// directories it read (getdents).
//
// A probe's name is read at the entry stop and its answer at the exit stop. The
// name is a claim, as a rename's is: another thread can rewrite the string
// between the tracer's read and the kernel's, and a probe has no descriptor to
// prove it. The exit stop reads the same address again and drops the probe on
// a difference. A tracee that rewrites and restores the string inside that
// window is not caught; that is the residual the design names.
//
// A listing is taken from the buffer the kernel filled for the tracee, read at
// the exit stop, and never from the directory afterwards.

// lookupErrnos are the errno names a probe records. The Pushgate reader holds
// the same set (judge-api/pkg/pushpolicy/lookups.go, kept equal by hand).
var lookupErrnos = map[string]bool{
	"ENOENT": true, "ENOTDIR": true, "EACCES": true, "ELOOP": true, "ENAMETOOLONG": true, "EINVAL": true,
	"EIO": true, "ENOMEM": true, "EOVERFLOW": true, "EPERM": true, "ENXIO": true, "ENODEV": true,
	"ESTALE": true, "EROFS": true, "ETXTBSY": true, "EOPNOTSUPP": true, "ETIMEDOUT": true,
}

// probeBeforeReread, when set by a test, runs between the tracer's two reads of
// a probe's name, where a sibling thread can rewrite it.
var probeBeforeReread func(pid int, addr uintptr)

// dirReadBeforeExit, when set by a test, runs at a getdents exit stop before the
// tracer reads anything about it, where a sibling can rename the directory.
var dirReadBeforeExit func(pid int)

// pendingProbe is a probe's name, kept from its entry stop to its exit stop.
type pendingProbe struct {
	syscall string
	addr    uintptr
	raw     string // the path as read at entry, in the recorded form
	abs     string // raw made absolute without a walk (lexicalAtPath)
	// dirfd is the base a relative name was placed against at entry.
	dirfd int32
	// epoch is vmEpoch at entry.
	epoch uint64
	// empty: the name read as "" at entry (handleProbeExit re-reads it).
	empty bool
	// buf is a readlink's result buffer, whose bytes the exit stop digests.
	buf uintptr
	// statBuf is a stat's result buffer, and statx whether it is a struct
	// statx (else the architecture's struct stat); the exit stop reads the
	// file's type and emptiness from it.
	statBuf uintptr
	statx   bool
	// accessMode is an access probe's mode argument.
	accessMode uint8
}

// pendingDirRead is a getdents call's arguments, kept from entry to exit.
type pendingDirRead struct {
	fd     int
	buf    uintptr
	legacy bool // linux_dirent, not linux_dirent64
	// churned: a task sharing the descriptor table entered a call that can
	// replace fd while this one ran, so fd at the exit stop may not be the
	// directory the kernel read.
	churned bool
	// pos is the descriptor's file position at the entry stop (fdinfo), and
	// posOK whether it could be read. The position belongs to the open file
	// description, which a dup, a fork or an inherited descriptor shares: a read
	// is one listing only if it began at 0 and each call began where the last
	// one ended.
	pos   int64
	posOK bool
	// path is the directory the descriptor named at the entry stop: a rename
	// between the kernel's batch and the exit stop's read of the link would
	// otherwise name the listing under a path the build never enumerated.
	path string
	// epoch is vmEpoch at entry.
	epoch uint64
}

// dirKey names one directory read in flight: a process and a descriptor.
type dirKey struct {
	proc *ProcessInfo
	fd   int
}

// dirAccum collects the entries of one directory read across getdents calls.
type dirAccum struct {
	path    string
	entries []dirEntry
	// endPos is the position the last call left the description at.
	endPos int64
	// bad: the read cannot be recorded (its descriptor moved, an entry did not
	// parse, the directory has no name). It is counted lost when it ends.
	bad bool
}

// ulongSize is the width of the unsigned long the legacy getdents record
// carries; that call exists on amd64 only here.
const ulongSize = 8

// maxDirBuf bounds what one getdents call is read back as: the kernel never
// returns more than the buffer it was given, and a tracee can give a huge one.
const maxDirBuf = 1 << 22

// spoil marks a read that cannot be recorded and releases what it buffered.
func (a *dirAccum) spoil() {
	a.bad = true
}

// listedEnd is where a finished read ended: a later call that returns 0 at the
// same place, on the same name, is the end of that read again and not a scan.
type listedEnd struct {
	path string
	pos  int64
}

// maxBufferedEntries bounds the entries held across every read in flight.
const maxBufferedEntries = 1 << 22

// releaseAccum gives back what a read buffered.
func (p *ptraceContext) releaseAccum(a *dirAccum) {
	p.lookups.buffered -= len(a.entries)
	a.entries = nil
}

// maxDirEntries bounds one directory read; past it the read is lost, never
// recorded as the entries seen so far.
const maxDirEntries = 1 << 20

// lookupState is the per-trace state of the lookup handlers.
type lookupState struct {
	probes   map[int]pendingProbe
	dirReads map[int]pendingDirRead
	accums   map[dirKey]*dirAccum
	// listed is the descriptors whose directory a read reached its end of
	// and nothing has read since: a further call that returns 0 is the same
	// end, not an empty directory.
	listed map[dirKey]listedEnd
	lost   uint64
	// aio: a tracee submitted native AIO, whose reads can write a result buffer
	// while the only thread is stopped.
	aio bool
	// seccompPending are the tasks inside a call that may install a filter (true: a
	// positive return means it failed): until its exit stop says it failed, the
	// filter is taken as installed.
	seccompPending map[int]bool
	// inheritedSeccomp: the root ran under a filter when the trace began;
	// seccompChecked: it has been read.
	inheritedSeccomp, seccompChecked bool
	// seccompOn: a tracee installed a seccomp filter, which can answer a call
	// without the kernel running it; no lookup is credited from then on.
	seccompOn bool
	// dupFrom is the descriptor a dup, dup2, dup3 or F_DUPFD in flight copies.
	dupFrom map[int]int
	// compat holds the tasks seen making calls through another syscall ABI.
	compat map[int]bool
	// buffered is the entries held across every read in flight.
	buffered int
	// multiThreaded holds the thread groups seen with a second thread.
	multiThreaded map[int]bool
	// sent holds the process groups that sent ancillary data over a socket: a
	// descriptor in it (SCM_RIGHTS) is held by the receiver too, so none of that
	// process's directory reads is exclusive from then on.
	sent map[int]bool
	// rootCache says, per task, whether the tracee's root and mount
	// namespace are cilock's, so a path read from /proc and a name placed against
	// /proc/<pid>/cwd mean the same thing to the record. Cleared by every call that
	// can change a root (chroot, pivot_root, unshare, setns, mount).
	rootCache map[int]bool
	// forked holds the process groups a fork has touched, parent or child: every
	// descriptor either held at the fork is one open file description in two
	// processes, including any number a later dup makes of it. ownDirs are the
	// descriptors opened after the taint, which only this process holds.
	forked  map[int]bool
	ownDirs map[dirKey]bool
	// fsShared and filesShared: a clone made a separate process that shares the
	// cwd or the descriptor table.
	fsShared, filesShared bool
	// vmPeers holds, for each process group, the other groups that share its
	// address space (a CLONE_VM child, a vfork child and its suspended parent, what
	// either of them shared with in turn): any of them can write what the group
	// reads. A group with a peer trusts no buffer. When a peer execs or ends, it
	// leaves the sets, so a shell that spawned a command is trusted again once the
	// command has exec'd (noteForkSharing, noteExecLookups, releaseProcessLookups).
	vmPeers map[int]map[int]bool
	// vmEpoch counts the changes to the sharing sets so far (a peer joining or leaving).
	// A buffer read at an exit stop is trusted only if none happened while its call ran:
	// a peer can write the buffer and be gone before the stop that would show it.
	vmEpoch map[int]uint64
	// mutableFlags marks a clone in flight whose flags came from tracee memory
	// (clone3's struct), which a thread can change before the kernel copies it.
	mutableFlags map[int]bool
	// cloneFlags are the flags of a clone in flight, by calling task, as read at its
	// entry stop; unreadable ones are all bits set.
	cloneFlags map[int]uint64
}

func (s *lookupState) lose() { s.lost++ }

// probeClass maps a probe syscall to the name a record carries, and says
// where its path and flags are. ok is false for a syscall that is no probe.
func probeClass(id uint64, args []uintptr) (class string, dirfd int32, pathAddr uintptr, ok bool) {
	at := func(flagsIdx int) string {
		if flagsIdx >= 0 && int(args[flagsIdx])&unix.AT_SYMLINK_NOFOLLOW != 0 {
			return "lstat"
		}
		return "stat"
	}
	dfd := func(i int) int32 { return int32(args[i]) } //nolint:gosec // an int dirfd register
	switch id {
	case sysStat:
		return "stat", unix.AT_FDCWD, args[0], true
	case sysLstat:
		return "lstat", unix.AT_FDCWD, args[0], true
	case sysAccess:
		return "access", unix.AT_FDCWD, args[0], true
	case sysReadlink:
		return "readlink", unix.AT_FDCWD, args[0], true
	case sysNewfstatat:
		return at(3), dfd(0), args[1], true
	case sysStatx:
		return at(2), dfd(0), args[1], true
	case sysFaccessat:
		return "access", dfd(0), args[1], true
	case sysFaccessat2:
		return "access", dfd(0), args[1], true
	case sysReadlinkat:
		return "readlink", dfd(0), args[1], true
	}
	return "", 0, 0, false
}

// keepProbe reads a probe's name at its entry stop. A name the tracer cannot
// read or place is a lost lookup, counted. A probe that names no path (an fstat
// by descriptor, or the empty name, which the kernel refuses whatever the
// filesystem holds) is not a lookup and is skipped.
func (p *ptraceContext) keepProbe(pid int, id uint64, args []uintptr) bool {
	class, dirfd, addr, ok := probeClass(id, args)
	if !ok {
		return false
	}
	if !p.sameRoot(pid) || p.seccompLive() {
		p.lookups.lose()
		return true
	}
	if id == sysFaccessat2 && int(args[3])&^unix.AT_EMPTY_PATH != 0 {
		// faccessat2 flags (AT_SYMLINK_NOFOLLOW, AT_EACCESS) change the answer
		// for a dangling link or a setuid process, and the record has no field
		// for them: counted lost rather than recorded as an access of the plain
		// kind (review of the reader, 2026-11-29).
		p.lookups.lose()
		return true
	}
	raw, err := p.readSyscallReg(pid, addr, MAX_PATH_LEN)
	if err != nil {
		p.lookups.lose()
		return true
	}
	if raw == "" {
		if emptyPathCall(id, args, class, dirfd) {
			// An empty name answers about a directory or file held by a
			// descriptor (or the cwd): readlinkat(fd, "") reads the target of a
			// symlink held by an O_PATH descriptor, faccessat2(AT_FDCWD, "",
			// W_OK, AT_EMPTY_PATH) asks whether the cwd is writable. The record
			// has no name for either, and the build may have branched on it.
			p.lookups.lose()
		}
		// Any other empty name is ENOENT whatever the filesystem holds, or
		// AT_EMPTY_PATH on a descriptor. A thread can fill the string in before
		// the kernel reads it, which turns it into a real lookup: kept to the
		// exit stop, where a name that is no longer empty is counted lost.
		if p.lookups.probes == nil {
			p.lookups.probes = make(map[int]pendingProbe)
		}
		p.lookups.probes[pid] = pendingProbe{addr: addr, empty: true}
		return true
	}
	// A relative name is resolved against a directory a sibling thread can
	// change under the call (chdir through a shared cwd, a dup2 over the dirfd),
	// and nothing at the exit stop shows it: only a thread group of one is
	// trusted to name it. An absolute name needs neither.
	if !strings.HasPrefix(raw, "/") && (!p.soleThread(pid) || p.lookups.fsShared || p.lookups.filesShared) {
		p.lookups.lose()
		return true
	}
	abs, placed := lexicalAtPath(pid, dirfd, raw, false)
	if !placed {
		p.lookups.lose()
		return true
	}
	if p.lookups.probes == nil {
		p.lookups.probes = make(map[int]pendingProbe)
	}
	p.lookups.probes[pid] = pendingProbe{syscall: class, addr: addr, raw: raw, abs: abs, dirfd: dirfd, epoch: p.vmEpochOf(pid), buf: readlinkBuf(id, args)}
	pp := p.lookups.probes[pid]
	if class == "readlink" {
		// A zero or negative buffer is rejected EINVAL before the name is looked
		// at: an answer about the length, not about the name.
		size := args[2]
		if id == sysReadlinkat {
			size = args[3]
		}
		if int32(size) <= 0 { //nolint:gosec // the kernel takes the length as an int: its low 32 bits, signed
			delete(p.lookups.probes, pid)
			p.lookups.lose()
			return true
		}
	}
	if class == "access" {
		mode := args[1]
		if id != sysAccess {
			mode = args[2]
		}
		if mode&^7 != 0 {
			// The kernel answers EINVAL to a mode with other bits: an answer
			// about the bits, not about the name, and not an F_OK.
			delete(p.lookups.probes, pid)
			p.lookups.lose()
			return true
		}
	}
	switch class {
	case "stat", "lstat":
		pp.statBuf, pp.statx = statBuf(id, args)
	case "access":
		if id == sysAccess {
			pp.accessMode = uint8(args[1] & 7) //nolint:gosec // masked to 3 bits
		} else {
			pp.accessMode = uint8(args[2] & 7) //nolint:gosec // masked to 3 bits
		}
	}
	p.lookups.probes[pid] = pp
	return true
}

// emptyPathCall reports whether a probe with an empty name is a question the
// record cannot carry, and so is lost: a readlinkat, an access check, or a stat
// of the cwd. An fstat of an open descriptor is not: the file was opened, and
// the open is in the read set. Any other empty name is ENOENT whatever the
// filesystem holds.
func emptyPathCall(id uint64, args []uintptr, class string, dirfd int32) bool {
	switch id {
	case sysReadlinkat:
		return true
	case sysFaccessat2:
		return int(args[3])&unix.AT_EMPTY_PATH != 0
	case sysNewfstatat:
		return int(args[3])&unix.AT_EMPTY_PATH != 0 && dirfd == unix.AT_FDCWD
	case sysStatx:
		return int(args[2])&unix.AT_EMPTY_PATH != 0 && dirfd == unix.AT_FDCWD
	}
	_ = class
	return false
}

// statBuf is the result buffer register of a stat-class call and whether the
// call fills a struct statx.
func statBuf(id uint64, args []uintptr) (buf uintptr, isStatx bool) {
	switch id {
	case sysStat, sysLstat:
		return args[1], false
	case sysNewfstatat:
		return args[2], false
	case sysStatx:
		return args[4], true
	}
	return 0, false
}

// statKind reads what a stat found from the buffer the kernel filled for the
// tracee: the file type, and for a regular file whether it is empty.
func (p *ptraceContext) statKind(pid int, pp pendingProbe) (string, bool) {
	if pp.statx {
		b, err := p.readTraceeBytes(pid, pp.statBuf, 48) // stx_mode at 28 (u16), stx_size at 40 (u64)
		if err != nil {
			return "", false
		}
		return statxKind(b)
	}
	b, err := p.readTraceeBytes(pid, pp.statBuf, statBufLen)
	if err != nil {
		return "", false
	}
	return kindOf(binary.LittleEndian.Uint32(b[statModeOff:]), binary.LittleEndian.Uint64(b[statSizeOff:])), true
}

// statxKind classifies a struct statx by the fields the kernel says it filled
// (stx_mask): a filesystem can return a statx with no type, or with a type and
// no size, and a zero in an unfilled slot must not become "empty".
func statxKind(b []byte) (string, bool) {
	const statxType, statxSize = 0x1, 0x200
	mask := binary.LittleEndian.Uint32(b[0:])
	if mask&statxType == 0 {
		return "", false
	}
	mode := uint32(binary.LittleEndian.Uint16(b[28:]))
	if mode&unix.S_IFMT == unix.S_IFREG && mask&statxSize == 0 {
		return "", false
	}
	return kindOf(mode, binary.LittleEndian.Uint64(b[40:])), true
}

// statRead is how many bytes statKind reads of a stat call's buffer.
func statRead(pp pendingProbe) int {
	if pp.statx {
		return 48
	}
	return statBufLen
}

// kindOf is the probe result suffix of a mode and size.
func kindOf(mode uint32, size uint64) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		if size == 0 {
			return ProbeOK + ":empty"
		}
		return ProbeOK + ":file"
	case unix.S_IFDIR:
		return ProbeOK + ":dir"
	case unix.S_IFLNK:
		return ProbeOK + ":symlink"
	case unix.S_IFIFO:
		return ProbeOK + ":fifo"
	case unix.S_IFSOCK:
		return ProbeOK + ":sock"
	case unix.S_IFCHR:
		return ProbeOK + ":chr"
	case unix.S_IFBLK:
		return ProbeOK + ":blk"
	}
	return ProbeOK + ":other"
}

// readlinkBuf is the result buffer register of a readlink call, 0 for any other.
func readlinkBuf(id uint64, args []uintptr) uintptr {
	switch id {
	case sysReadlink:
		return args[1]
	case sysReadlinkat:
		return args[2]
	}
	return 0
}

// handleProbeExit records a probe at its exit stop with the kernel's answer.
func (p *ptraceContext) handleProbeExit(pid int, regs unix.PtraceRegs) {
	pp, ok := p.lookups.probes[pid]
	if !ok {
		return
	}
	delete(p.lookups.probes, pid)
	if p.seccompLive() {
		// A filter installed between the entry stop and this one (by a thread, with
		// its sync flag) can have answered this very call.
		p.lookups.lose()
		return
	}
	if pp.empty {
		if probeBeforeReread != nil {
			probeBeforeReread(pid, pp.addr)
		}
		if again, err := p.readSyscallReg(pid, pp.addr, MAX_PATH_LEN); err != nil || again != "" {
			p.lookups.lose()
		}
		return
	}
	result := ProbeOK
	if ret := getSyscallReturn(regs); ret < 0 {
		result = unix.ErrnoName(syscall.Errno(-ret)) //nolint:gosec // a negative errno
		// EINVAL from a stat or an access is the kernel refusing the flags or the
		// mask, not an answer about the name; from a readlink it is "not a
		// symlink", and the length was checked at entry.
		if !lookupErrnos[result] || (result == "EINVAL" && pp.syscall != "readlink") {
			// An errno outside the closed set is not an answer about this
			// name: a bad address (EFAULT), a dirfd that names nothing
			// (EBADF), a restart (ERESTARTSYS), a signal (EINTR). Counted, so
			// the read set says it is incomplete, and never written, so the
			// reader never sees a name it refuses.
			p.lookups.lose()
			return
		}
	}
	// The kernel read the name after the tracer did. The same address read
	// again must still hold the same bytes, or another thread of the tracee
	// rewrote it and the name is not the one the kernel looked up.
	if probeBeforeReread != nil {
		probeBeforeReread(pid, pp.addr)
	}
	if again, err := p.readSyscallReg(pid, pp.addr, MAX_PATH_LEN); err != nil || again != pp.raw {
		p.lookups.lose()
		return
	}
	// A relative name was placed against a directory at entry; if a path of
	// that directory changed under the call (a rename of it, a replaced
	// descriptor), the answer is about another directory than the name says.
	if !strings.HasPrefix(pp.raw, "/") {
		if abs, ok := lexicalAtPath(pid, pp.dirfd, pp.raw, false); !ok || abs != pp.abs {
			p.lookups.lose()
			return
		}
	}
	if result == ProbeOK && (pp.syscall == "stat" || pp.syscall == "lstat") {
		kind, ok := p.statKind(pid, pp)
		if !ok || pp.epoch != p.vmEpochOf(pid) || !p.bufferStable(pid, pp.statBuf, statRead(pp)) {
			p.lookups.lose()
			return
		}
		result = kind
	}
	var target string
	if pp.syscall == "readlink" && result == ProbeOK {
		// The bytes the kernel put in the tracee's buffer, which another
		// thread can overwrite after the call returns: read now, at the stop.
		n := int(getSyscallReturn(regs))
		b, err := p.readTraceeBytes(pid, pp.buf, n)
		if err != nil || pp.epoch != p.vmEpochOf(pid) || !p.bufferStable(pid, pp.buf, n) {
			p.lookups.lose()
			return
		}
		sum := sha256.Sum256(b)
		target = hex.EncodeToString(sum[:])
	}
	pr := PathProbe{Path: pp.abs, Syscall: pp.syscall, Result: result, Target: target}
	if pp.syscall == "access" {
		pr.Mode = pp.accessMode
	}
	p.commitProbe(pid, pr)
}

// commitProbe files a probe on its process, once.
func (p *ptraceContext) commitProbe(pid int, pr PathProbe) {
	rec := p.getProcInfo(pid)
	if _, dup := rec.probeSeen[pr]; dup {
		return
	}
	if len(rec.Probes) >= maxProbesPerProcess {
		p.lookups.lose()
		return
	}
	if rec.probeSeen == nil {
		rec.probeSeen = make(map[PathProbe]struct{})
	}
	rec.probeSeen[pr] = struct{}{}
	rec.Probes = append(rec.Probes, pr)
}

// keepDirRead keeps a getdents call's arguments at its entry stop.
func (p *ptraceContext) keepDirRead(pid int, id uint64, args []uintptr) {
	fd := int(int32(args[0])) //nolint:gosec // an int descriptor register
	churn, _ := p.fdMutationsOf(pid, fd)
	if p.lookups.dirReads == nil {
		p.lookups.dirReads = make(map[int]pendingDirRead)
	}
	pos, posOK := dirPos(pid, fd)
	entry := pendingDirRead{fd: fd}
	p.lookups.dirReads[pid] = pendingDirRead{fd: fd, buf: args[1], legacy: id == sysGetdents, churned: len(churn) > 0, pos: pos, posOK: posOK, path: p.dirPath(pid, entry), epoch: p.vmEpochOf(pid)}
}

// noteDirReadChurn marks the getdents calls in flight in tasks that share
// tid's descriptor table when tid enters a call that can replace r.
func (p *ptraceContext) noteDirReadChurn(tid int, r fdRange) {
	for other, d := range p.lookups.dirReads {
		if other != tid && r.has(int64(d.fd)) && p.sharesFDTable(other, tid) {
			d.churned = true
			p.lookups.dirReads[other] = d
		}
	}
}

// handleDirReadExit takes the entries the kernel returned in the tracee's own
// buffer and, when a call returns 0, records the directory.
func (p *ptraceContext) handleDirReadExit(pid int, regs unix.PtraceRegs) {
	d, ok := p.lookups.dirReads[pid]
	if !ok {
		return
	}
	delete(p.lookups.dirReads, pid)
	if dirReadBeforeExit != nil {
		dirReadBeforeExit(pid)
	}
	if p.seccompLive() {
		// A filter can end a read at once with a zero, or hand back entries the
		// kernel never produced: no read is credited, an end-of-file included.
		if acc := p.lookups.accums[dirKey{proc: p.getProcInfo(pid), fd: d.fd}]; acc != nil {
			p.dropAccum(dirKey{proc: p.getProcInfo(pid), fd: d.fd}, acc)
		} else {
			p.lookups.lose()
		}
		return
	}
	rec := p.getProcInfo(pid)
	key := dirKey{proc: rec, fd: d.fd}
	n := getSyscallReturn(regs)
	acc := p.lookups.accums[key]
	switch {
	case n < 0:
		// A failed scan (ESTALE, EIO, a directory removed under the call) is an
		// answer the build may have handled and gone on; the record has no field
		// for it, so it is counted, and a read in progress is lost with it.
		if acc != nil {
			p.dropAccum(key, acc)
		} else {
			p.lookups.lose()
		}
		return
	case n == 0:
		if d.churned || p.ioUringUntraced > 0 {
			// The descriptor at this stop may not be the one the call read: a
			// replacement already at its end would sign an empty directory.
			if acc != nil {
				p.dropAccum(key, acc)
			} else {
				p.lookups.lose()
			}
			return
		}
		p.endDirRead(pid, d, key, acc, rec)
		return
	}
	delete(p.lookups.listed, key)
	path := p.dirPath(pid, d)
	if path != d.path {
		// Renamed (or replaced) between the entry stop and now: the batch is of
		// one directory and the name read at the exit is of another.
		if acc != nil {
			p.dropAccum(key, acc)
		} else {
			p.lookups.lose()
		}
		return
	}
	if acc != nil && acc.path != path {
		p.dropAccum(key, acc) // the descriptor named another directory since the last call
		acc = nil
	}
	if acc == nil {
		acc = &dirAccum{path: path}
		if p.lookups.accums == nil {
			p.lookups.accums = make(map[dirKey]*dirAccum)
		}
		p.lookups.accums[key] = acc
		// A read is one listing only from position 0: another descriptor on the
		// same open file description may have read the front of it.
		acc.bad = path == "" || !d.posOK || d.pos != 0
	} else if !d.posOK || d.pos != acc.endPos {
		acc.bad = true // another reader moved the shared position since this one's last call
	}
	if p.dirShared(pid, key) || !p.soleThread(pid) || p.seccompLive() {
		// Another holder of the description can move the position between
		// the tracer's samples: a fork left it in two processes, or a second
		// thread reads it through its own descriptor.
		acc.bad = true
	}
	if end, ok := dirPos(pid, d.fd); ok {
		acc.endPos = end
	} else {
		acc.bad = true
	}
	if acc.bad {
		return
	}
	if d.churned || p.ioUringUntraced > 0 {
		p.releaseAccum(acc)
		acc.spoil() // fd at this stop may not be the directory the call read
		return
	}
	if p.seccompLive() || d.epoch != p.vmEpochOf(pid) || !p.bufferStable(pid, d.buf, int(n)) {
		acc.bad = true // a sibling thread could have rewritten the entries after the kernel wrote them
		return
	}
	size := int(n)
	buf, err := p.readTraceeBytes(pid, d.buf, size)
	if err != nil {
		acc.bad = true
		return
	}
	var es []dirEntry
	var whole bool
	if d.legacy {
		es, whole = parseDirentsOld(buf, ulongSize)
	} else {
		es, whole = parseDirents64(buf)
	}
	if !whole || len(acc.entries)+len(es) > maxDirEntries || p.lookups.buffered+len(es) > maxBufferedEntries {
		// One read, or every read in flight together, is past what the tracer
		// holds: lost, and what it held is released.
		p.releaseAccum(acc)
		acc.bad = true
		return
	}
	acc.entries = append(acc.entries, es...)
	p.lookups.buffered += len(es)
}

// endDirRead handles a getdents call that returned 0. A listing ends only on a
// call that began where the last one ended; a first call that returns 0 is an
// empty directory only if it began at position 0, else the descriptor's
// description was read to its end by someone else and this saw none of it.
func (p *ptraceContext) endDirRead(pid int, d pendingDirRead, key dirKey, acc *dirAccum, rec *ProcessInfo) {
	if p.dirShared(pid, key) || !p.soleThread(pid) {
		if acc != nil {
			p.dropAccum(key, acc)
		} else {
			p.lookups.lose()
		}
		return
	}
	if end, done := p.lookups.listed[key]; done && acc == nil && d.posOK && d.pos == end.pos && p.dirPath(pid, d) == end.path {
		return // the end of the read just recorded, asked for again (readdir after EOF)
	}
	if acc == nil {
		// A call that returns 0 with no read in progress is a scan of its own: an
		// empty directory if it began at 0, otherwise the end of one this process
		// did not see begin (and, after a rewinddir that found nothing, a scan
		// that returned nothing: what the process received).
		acc = &dirAccum{path: p.dirPath(pid, d)}
		// The name at entry and the name now must be the same directory's.
		acc.bad = acc.path == "" || !d.posOK || d.pos != 0 || acc.path != d.path
	} else if !d.posOK || d.pos != acc.endPos || p.dirPath(pid, d) != acc.path || d.path != acc.path {
		// A different position, or the descriptor now names another directory
		// (a rename keeps the position, and an unread entry removed after it
		// would be signed as part of the listing).
		p.releaseAccum(acc)
		acc.spoil()
	}
	p.finishAccum(key, acc, rec)
}

// dirShared reports whether the descriptor may share its open file description
// with another process: a fork left it in two, a clone shares the table, or
// a descriptor was received over a socket (filesReceived).
func (p *ptraceContext) dirShared(pid int, key dirKey) bool {
	if p.lookups.filesShared || p.filesReceived > 0 {
		return true
	}
	return p.lookups.sent[p.tgidOf(pid)] || p.dirTainted(p.tgidOf(pid)) && !p.lookups.ownDirs[key]
}

// dirTainted: the process may hold directory descriptors it did not open: a
// fork touched it, or it is the traced root, which inherits whatever cilock's
// launcher passed.
func (p *ptraceContext) dirTainted(tgid int) bool {
	return p.lookups.forked[tgid] || tgid == p.parentPid
}

// noteOwnFD runs when an open returns fd in a process a fork has touched: a
// descriptor made after the taint is held by this process alone, unless a
// later fork shares it (noteForkSharing).
func (p *ptraceContext) noteOwnFD(pid int, fd int64) {
	if !p.dirTainted(p.tgidOf(pid)) || fd < 0 || p.lookups.sent[p.tgidOf(pid)] {
		return
	}
	if p.lookups.ownDirs == nil {
		p.lookups.ownDirs = make(map[dirKey]bool)
	}
	p.lookups.ownDirs[dirKey{proc: p.getProcInfo(pid), fd: int(fd)}] = true
}

// dirPos is the file position of descriptor fd of pid, from fdinfo.
func dirPos(pid, fd int) (int64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, fd)) //nolint:gosec // G304: a tracee's fdinfo
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "pos:"); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// bufferPrivate reports whether every byte of [addr, addr+n) in pid is in a
// private mapping, so no other process can write it through a shared one. A
// MAP_SHARED mapping (a file, shmem, a memfd) can be written by a second
// process while the caller sits in its exit stop, and a single-thread check
// does not see that.
func bufferPrivate(pid int, addr uintptr, n int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid)) //nolint:gosec // G304: a tracee's maps
	if err != nil {
		return false
	}
	lo, hi := uint64(addr), uint64(addr)+uint64(n) //nolint:gosec // an address and a bounded length
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || len(f[1]) != 4 {
			continue
		}
		a, z, ok := strings.Cut(f[0], "-")
		if !ok {
			continue
		}
		start, e1 := strconv.ParseUint(a, 16, 64)
		end, e2 := strconv.ParseUint(z, 16, 64)
		if e1 != nil || e2 != nil || end <= lo || start >= hi {
			continue
		}
		if f[1][3] != 'p' {
			return false
		}
		if start <= lo && end >= hi {
			return true
		}
		if start <= lo {
			lo = end
		} else {
			return false // a hole in the range: not mapped
		}
	}
	return lo >= hi
}

// bufferStable reports whether nothing but the stopped thread could have
// changed the tracee's result buffer between the kernel's write and this
// read. A sibling thread runs while the caller sits in its exit stop, and a
// hostile one can overwrite the buffer the moment it fills, which no re-read
// shows. So only a thread group of one is trusted: its threads are read from
// the kernel (/proc status Threads), never inferred, and a process that has
// been seen with more than one stays multi-threaded.
func (p *ptraceContext) bufferStable(pid int, addr uintptr, n int) bool {
	tgid := pid
	if g, ok := p.threadGroup[pid]; ok {
		tgid = g
	}
	return p.buffersTrusted(tgid) && p.soleThread(pid) && bufferPrivate(tgid, addr, n)
}

// buffersTrusted is the trace-wide half of bufferStable: nothing the tracer knows
// of can write a tracee's memory from outside the stopped thread.
func (p *ptraceContext) buffersTrusted(tgid int) bool {
	return len(p.lookups.vmPeers[tgid]) == 0 && p.clonesUntraced == 0 && p.memoryCrossProcess == 0 && p.filesReceived == 0 &&
		p.ioUringUntraced == 0 && !p.lookups.aio
}

// noteVfork runs at the entry of a native vfork: a clone with CLONE_VM and
// CLONE_VFORK, decided at the child's creation (noteForkSharing).
func (p *ptraceContext) noteVfork(pid int) {
	p.keepCloneFlags(pid, unix.CLONE_VM|unix.CLONE_VFORK)
}

func (p *ptraceContext) keepCloneFlags(pid int, flags uint64) {
	if p.lookups.cloneFlags == nil {
		p.lookups.cloneFlags = make(map[int]uint64)
	}
	p.lookups.cloneFlags[pid] = flags
}

// noteCloneSharing runs at a clone's entry stop. It keeps the flags for the
// child's creation, where whether the memory is shared is asked of the kernel
// (the flags are tracee memory a thread can change before the kernel copies
// them), and notes what the flags say about the cwd and the descriptor table.
func (p *ptraceContext) noteCloneSharing(pid int, id uint64, args []uintptr) {
	flags := uint64(args[0])
	if id == unix.SYS_CLONE3 {
		b, err := p.readTraceeBytes(pid, args[0], 8)
		if err != nil {
			p.keepCloneFlags(pid, ^uint64(0)) // unreadable: every bit, the worst case
			return
		}
		flags = binary.LittleEndian.Uint64(b)
	}
	p.keepCloneFlags(pid, flags)
	if id == unix.SYS_CLONE3 {
		if p.lookups.mutableFlags == nil {
			p.lookups.mutableFlags = make(map[int]bool)
		}
		p.lookups.mutableFlags[pid] = true
	}
}

// noteExecLookups runs at an exec: the group has a memory of its own now.
func (p *ptraceContext) noteExecLookups(pid int) {
	tgid := p.tgidOf(pid)
	p.leaveVMPeers(tgid)
	// Every other thread of the group is gone: what the kernel says of it now
	// (Threads: in /proc) is read again, not carried over from before the exec.
	delete(p.lookups.multiThreaded, tgid)
}

// noteForkSharing runs when a process forks: every directory descriptor the
// parent holds is now one open file description in two processes, whose
// position either can move. A listing read through one of those descriptors
// is lost: the tracer samples the position at its own stops, and a read by the
// other process in between cannot be told from continuity.
func (p *ptraceContext) noteForkSharing(parent, child, cause int) {
	// The flags kept at the entry stop belong to this one call, whatever it made.
	flags, haveFlags := p.lookups.cloneFlags[parent]
	// A clone3's struct is tracee memory that a thread, or another process through a
	// shared mapping, can change: its flags are not trusted where the kernel cannot be asked.
	mutable := p.lookups.mutableFlags[parent]
	delete(p.lookups.cloneFlags, parent)
	delete(p.lookups.mutableFlags, parent)
	ptg, ctg := parent, child
	if g, ok := p.threadGroup[parent]; ok {
		ptg = g
	}
	if g, ok := p.threadGroup[child]; ok {
		ctg = g
	}
	if ptg == ctg {
		// A thread: the same process, the same descriptors, and from here a
		// second task that can write the first's buffers even if it is gone
		// before the next stop reads Threads:.
		if p.lookups.multiThreaded == nil {
			p.lookups.multiThreaded = make(map[int]bool)
		}
		p.lookups.multiThreaded[ptg] = true
		return
	}
	// Whether the child shares the parent's address space is asked of the kernel
	// at the child's creation, not read from the clone flags, which a thread of a
	// multi-threaded parent can change between the entry stop's read and the
	// kernel's copy (clone3's struct). A kernel built without kcmp answers ENOSYS
	// and the flags stand; any other failure is taken as sharing.
	// The kernel's event does not say whether the memory is shared: a clone with
	// CLONE_VM and the SIGCHLD exit signal is reported as a fork. It is asked, and
	// where it cannot answer the flags stand (a native fork or vfork has its own).
	shared, err := sameAddressSpace(parent, child)
	switch {
	case err == nil:
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM):
		shared = cause == unix.PTRACE_EVENT_VFORK || !haveFlags || flags&unix.CLONE_VM != 0 || mutable
	default:
		shared = true
	}
	// A separate process that shares the cwd or the descriptor table can change what
	// a relative name or a descriptor number means under a call: asked of the kernel
	// once the child exists, so a clone3 feature probe that created none sets nothing,
	// and where it cannot be asked the flags stand, unless they are a clone3's, which
	// a thread can change (unknown ones share).
	if sharesResource(parent, child, kcmpFS, flags, haveFlags && !mutable, unix.CLONE_FS) {
		p.lookups.fsShared = true
	}
	if sharesResource(parent, child, kcmpFiles, flags, haveFlags && !mutable, unix.CLONE_FILES) {
		p.lookups.filesShared = true
	}
	if shared {
		// Every group that shared the parent's memory now shares the child's too,
		// and the parent, even suspended in a vfork, will run beside whatever the
		// child shares with when it resumes: the peers are tracked as a set, and
		// each leaves it at its exec or exit.
		p.joinVMPeers(ptg, ctg)
	}
	if p.lookups.forked == nil {
		p.lookups.forked = make(map[int]bool)
	}
	p.lookups.forked[ptg], p.lookups.forked[ctg] = true, true
	// What the parent had opened is now in two processes: nothing it opened
	// before this fork is its alone.
	if len(p.lookups.ownDirs) > 0 {
		prec := p.getProcInfo(ptg)
		for key := range p.lookups.ownDirs {
			if key.proc == prec {
				delete(p.lookups.ownDirs, key)
			}
		}
	}
}

// soleThread reports whether pid's thread group is one thread, read from the
// kernel and never inferred; a group seen with a second thread stays so.
func (p *ptraceContext) soleThread(pid int) bool {
	tgid := pid
	if g, ok := p.threadGroup[pid]; ok {
		tgid = g
	}
	if p.lookups.multiThreaded[tgid] {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tgid)) //nolint:gosec // G304: a tracee's status
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Threads:"); ok {
			if strings.TrimSpace(v) == "1" {
				return true
			}
			if p.lookups.multiThreaded == nil {
				p.lookups.multiThreaded = make(map[int]bool)
			}
			p.lookups.multiThreaded[tgid] = true
			return false
		}
	}
	return false
}

// readTraceeBytes reads n bytes at addr in the tracee.
func (p *ptraceContext) readTraceeBytes(pid int, addr uintptr, n int) ([]byte, error) {
	if n <= 0 || n > maxDirBuf {
		return nil, fmt.Errorf("a getdents buffer of %d bytes", n)
	}
	buf := make([]byte, n)
	local := []unix.Iovec{{Base: &buf[0], Len: getNativeUint(n)}}
	remote := []unix.RemoteIovec{{Base: addr, Len: n}}
	got, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err != nil {
		return nil, err
	}
	if got != n {
		return nil, fmt.Errorf("read %d of %d bytes", got, n)
	}
	return buf, nil
}

// dirPath names the directory fd refers to at the exit stop, as the kernel
// names it (the /proc link), or "" when it is not an absolute path of a live
// directory: a deleted directory, a pipe, a descriptor that has since closed.
func (p *ptraceContext) dirPath(pid int, d pendingDirRead) string {
	if !p.sameRoot(pid) {
		return ""
	}
	t, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, d.fd))
	if err != nil || !strings.HasPrefix(t, "/") || strings.HasSuffix(t, " (deleted)") {
		return ""
	}
	return recordedPath(t)
}

// finishAccum ends a read at its 0-byte call.
func (p *ptraceContext) finishAccum(key dirKey, acc *dirAccum, rec *ProcessInfo) {
	delete(p.lookups.accums, key)
	defer p.releaseAccum(acc)
	if acc.bad || hasDuplicateEntry(acc.entries) || len(rec.Listings) >= maxListingsPerProcess {
		// A name twice is a directory read from the start again (rewinddir)
		// or read while it changed: what the process received is not a set.
		p.lookups.lose()
		return
	}
	if p.lookups.listed == nil {
		p.lookups.listed = make(map[dirKey]listedEnd)
	}
	p.lookups.listed[key] = listedEnd{path: acc.path, pos: acc.endPos}
	digest, n := listingDigest(acc.entries)
	rec.Listings = append(rec.Listings, DirListing{Path: acc.path, Digest: digest, Entries: n})
}

// dropAccum forgets a read that cannot end whole.
func (p *ptraceContext) dropAccum(key dirKey, acc *dirAccum) {
	delete(p.lookups.accums, key)
	p.releaseAccum(acc)
	p.lookups.lose()
}

// finishLookups counts every directory read the trace ended in the middle of, and
// a filter the tracee installed.
func (p *ptraceContext) finishLookups() {
	for key, acc := range p.lookups.accums {
		p.dropAccum(key, acc)
	}
	// A filter the tracee installed may have answered a lookup that no stop
	// showed: with the tracer's own filter trapping the call, the tracee's
	// SECCOMP_RET_ERRNO outranks SECCOMP_RET_TRACE and no handler runs to count
	// it. The filter itself is the loss.
	if p.seccompLive() {
		p.lookups.lose()
	}
}

// hasDuplicateEntry: a name twice, whatever its type, is a directory read from
// the start again or changed between batches; what the process received is not a set.
func hasDuplicateEntry(es []dirEntry) bool {
	seen := make(map[string]struct{}, len(es))
	for _, e := range es {
		if _, dup := seen[e.name]; dup {
			return true
		}
		seen[e.name] = struct{}{}
	}
	return false
}

// forgetDirReads runs at the entry of a call that can close or replace the
// descriptors in r: a directory read in progress on one is lost, and a read
// recorded on one no longer vouches for whatever the number names next.
func (p *ptraceContext) forgetDirReads(tid int, r fdRange) {
	if len(p.lookups.accums) == 0 && len(p.lookups.listed) == 0 && len(p.lookups.ownDirs) == 0 {
		return // the common close: nothing in flight, and no record to look up
	}
	rec := p.getProcInfo(tid)
	if r.lo == r.hi {
		// One descriptor: no scan of the trace's tables.
		key := dirKey{proc: rec, fd: int(r.lo)} //nolint:gosec // a descriptor number
		if acc := p.lookups.accums[key]; acc != nil {
			p.dropAccum(key, acc)
		}
		delete(p.lookups.listed, key)
		delete(p.lookups.ownDirs, key)
		return
	}
	for key, acc := range p.lookups.accums {
		if key.proc == rec && r.has(int64(key.fd)) {
			p.dropAccum(key, acc)
		}
	}
	for key := range p.lookups.listed {
		if key.proc == rec && r.has(int64(key.fd)) {
			delete(p.lookups.listed, key)
		}
	}
	for key := range p.lookups.ownDirs {
		if key.proc == rec && r.has(int64(key.fd)) {
			delete(p.lookups.ownDirs, key) // the number names another description now
		}
	}
}

// dropPendingLookups forgets what a task that is gone had in flight.
func (p *ptraceContext) dropPendingLookups(tid int) {
	// A call in flight when its thread is reaped may have run: a killed thread
	// leaves no exit stop to say what it answered. Each is a lookup lost.
	if _, ok := p.lookups.probes[tid]; ok {
		p.lookups.lose()
	}
	if _, ok := p.lookups.dirReads[tid]; ok {
		p.lookups.lose()
	}
	delete(p.lookups.probes, tid)
	delete(p.lookups.dirReads, tid)
	delete(p.lookups.dupFrom, tid)
	delete(p.lookups.rootCache, tid)
}

// releaseProcessLookups runs when a process's leader is reaped: a directory read
// it left unfinished is lost, and its buffered entries are released now and not
// when the trace ends.
func (p *ptraceContext) releaseProcessLookups(tid int) {
	// The number is free for reuse: nothing said about this thread group holds
	// for a later one.
	delete(p.lookups.multiThreaded, tid)
	delete(p.lookups.sent, tid)
	delete(p.lookups.forked, tid)
	p.leaveVMPeers(tid)
	delete(p.lookups.rootCache, tid)
	delete(p.lookups.compat, tid)
	if len(p.lookups.accums) == 0 && len(p.lookups.listed) == 0 && len(p.lookups.ownDirs) == 0 {
		return
	}
	rec := p.getProcInfo(tid)
	for key, acc := range p.lookups.accums {
		if key.proc == rec {
			p.dropAccum(key, acc)
		}
	}
	// The process's descriptors close with it, with no close call to say so.
	for key := range p.lookups.listed {
		if key.proc == rec {
			delete(p.lookups.listed, key)
		}
	}
	for key := range p.lookups.ownDirs {
		if key.proc == rec {
			delete(p.lookups.ownDirs, key)
		}
	}
}

// openErrnos and execErrnos are the failures of an open or an exec that answer
// about the name alone. An open that fails EACCES, EEXIST or EISDIR answers
// about the flags and the mode as much as the name, and is counted lost.
var (
	openErrnos = map[string]bool{"ENOENT": true, "ENOTDIR": true}
)

// failedName records an open or an exec that failed as a probe of its name:
// PATH search and a read of a file that is not there branch on it as on a stat.
// The name is the one read at the entry stop and read again now; a relative one
// is trusted only where nothing else can change the directory it resolves in.
func (p *ptraceContext) failedName(pid int, class, raw string, dirfd int32, addr uintptr, entryAbs string, flags int, ret int64, allowed map[string]bool) {
	errno := unix.ErrnoName(syscall.Errno(-ret)) //nolint:gosec // a negative errno
	if raw != "" && (!p.sameRoot(pid) || p.seccompLive()) {
		p.lookups.lose()
		return
	}
	if raw == "" {
		// An empty name is ENOENT whatever the filesystem holds, unless a thread
		// filled it in before the kernel read it, which makes it a real lookup.
		if probeBeforeReread != nil {
			probeBeforeReread(pid, addr)
		}
		if again, err := p.readSyscallReg(pid, addr, MAX_PATH_LEN); err != nil || again != "" {
			p.lookups.lose()
		}
		return
	}
	if !allowed[errno] || (class == "open" && flags&unix.O_NOFOLLOW != 0) || (errno == "ENOTDIR" && flags&unix.O_DIRECTORY != 0) || (class == "open" && (flags&unix.O_CREAT != 0 || flags&unix.O_TMPFILE == unix.O_TMPFILE)) {
		// An open that may create answers ENOENT for a missing parent where a
		// read-only open of the same name, once the parent exists, would find the
		// name absent too but the creating one would succeed: the probe carries
		// no flags to repeat the check with, so a creation attempt is lost.
		// An open of a regular file with O_DIRECTORY answers ENOTDIR where a plain
		// read-only open would have succeeded: about the flag, not the name.
		if raw != "" {
			p.lookups.lose()
		}
		return
	}
	if !strings.HasPrefix(raw, "/") && (!p.soleThread(pid) || p.lookups.fsShared || p.lookups.filesShared) {
		p.lookups.lose()
		return
	}
	if probeBeforeReread != nil {
		probeBeforeReread(pid, addr)
	}
	abs, placed := lexicalAtPath(pid, dirfd, raw, false)
	if !placed || abs != entryAbs {
		// The base a relative name resolved in moved under the call (a rename of
		// the directory, a replaced descriptor): the answer is about another
		// directory than the name placed at entry says.
		p.lookups.lose()
		return
	}
	if again, err := p.readSyscallReg(pid, addr, MAX_PATH_LEN); err != nil || again != raw {
		p.lookups.lose()
		return
	}
	p.commitProbe(pid, PathProbe{Path: abs, Syscall: class, Result: errno})
}

// handleExecNameExit runs at the exit of execve and execveat. A failed exec is a
// lookup the record cannot carry. The kernel does not say which file it failed
// on: ENOENT is the name absent, or a script's interpreter, or an ELF's loader;
// EACCES the file's own bit, or the interpreter's, or a directory's; ENOEXEC the
// file's format or its interpreter's. Nothing the tracer can read afterwards
// attributes it (an lstat of the name races the build and reads the name, not the
// lookup the kernel made), so a failed exec is counted lost and never recorded. A
// kernel-side tracer that sees the lookup itself can record it
// (docs/design/planned/tracer-probes-listings.md). One that worked is an exec and
// is recorded by its own event.
func (p *ptraceContext) handleExecNameExit(pid int, regs unix.PtraceRegs) {
	if getSyscallReturn(regs) < 0 {
		p.lookups.lose()
	}
}

// sameRoot reports whether pid's root and mount namespace are cilock's. A name
// read from /proc/<pid>/fd or /proc/<pid>/cwd is in the tracee's root: in a
// chroot it is a path the record's reader would resolve in another one, so a
// lookup named that way is lost.
func (p *ptraceContext) sameRoot(tid int) bool {
	// Per task, not per thread group: a root and a mount namespace belong to one
	// task, and a worker thread can unshare while its siblings do not.
	if v, ok := p.lookups.rootCache[tid]; ok {
		return v
	}
	view, ok := traceeView(tid)
	same := ok && view == ""
	if p.lookups.rootCache == nil {
		p.lookups.rootCache = make(map[int]bool)
	}
	p.lookups.rootCache[tid] = same
	return same
}

// noteSentFDs runs at the entry of sendmsg and sendmmsg: a message with control
// data may carry descriptors (SCM_RIGHTS), which puts an open file description in
// another process whose reads move the position. msg is the msghdr (or the first
// of n mmsghdr, 64 bytes each); one whose control length cannot be read is taken
// as carrying some.
func (p *ptraceContext) noteSentFDs(pid int, msg uintptr, n int) {
	const msghdrSize, controllenOff, mmsghdrSize, maxMsgs = 56, 40, 64, 1024
	if n > maxMsgs {
		n = maxMsgs
	}
	for i := 0; i < n; i++ {
		b, err := p.readTraceeBytes(pid, msg+uintptr(i)*mmsghdrSize, msghdrSize)
		if err != nil || binary.LittleEndian.Uint64(b[controllenOff:]) != 0 {
			if p.lookups.sent == nil {
				p.lookups.sent = make(map[int]bool)
			}
			p.lookups.sent[p.tgidOf(pid)] = true
			return
		}
	}
}

// loseCompat counts a 32-bit task's call that the dispatch matched to one of the
// lookup handlers by number. Its ABI numbers its syscalls differently (an ia32
// access is 33, where the amd64 table has 21), so the call reached the wrong
// handler or none, and every lookup such a task made is unrecorded: the first of
// each task is counted, and the trace's lookups are not credited as complete.
func (s *lookupState) loseCompat(tid int) {
	if s.compat == nil {
		s.compat = make(map[int]bool)
	}
	if !s.compat[tid] {
		s.compat[tid] = true
		s.lost++
	}
}

// noteDupEntry keeps the descriptor a dup in flight copies, when it is one the
// process opened itself: the copy shares its description and nobody else's.
func (p *ptraceContext) noteDupEntry(pid, oldfd int) {
	tgid := p.tgidOf(pid)
	if !p.dirTainted(tgid) || len(p.lookups.ownDirs) == 0 {
		return
	}
	if !p.lookups.ownDirs[dirKey{proc: p.getProcInfo(pid), fd: oldfd}] {
		return
	}
	if p.lookups.dupFrom == nil {
		p.lookups.dupFrom = make(map[int]int)
	}
	p.lookups.dupFrom[pid] = oldfd
}

// noteDupExit gives the copy the original's standing: held by this process
// alone. The position checks still hold a scan split across the two to account.
func (p *ptraceContext) noteDupExit(pid int, ret int64) {
	old, ok := p.lookups.dupFrom[pid]
	if !ok {
		return
	}
	delete(p.lookups.dupFrom, pid)
	if ret < 0 || p.lookups.sent[p.tgidOf(pid)] {
		return
	}
	_ = old
	if p.lookups.ownDirs == nil {
		p.lookups.ownDirs = make(map[dirKey]bool)
	}
	p.lookups.ownDirs[dirKey{proc: p.getProcInfo(pid), fd: int(ret)}] = true
}

// noteInheritedSeccomp reads, once, at the root's first syscall stop, whether the
// command began under a seccomp filter (/proc/<pid>/status "Seccomp: 2"). It does
// not stop the lookups: a filter's answer is a function of the call and never of
// the filesystem, and the runtime's filter is the environment a rerun shares. It
// says so in coverage.lookups.inheritedSeccomp.
func (p *ptraceContext) noteInheritedSeccomp(pid int) {
	if p.lookups.seccompChecked || pid != p.parentPid {
		return
	}
	p.lookups.seccompChecked = true
	p.lookups.inheritedSeccomp = seccompMode(pid) != 0
}

// seccompMode is the Seccomp: field of /proc/<pid>/status: 0 none, 1 strict, 2
// filter. An unreadable one is taken as a filter.
func seccompMode(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)) //nolint:gosec // G304: a tracee's status
	if err != nil {
		return 2
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return 2
			}
			return n
		}
	}
	return 0 // a kernel built without seccomp has no field
}

// seccompLive reports whether a filter the tracee installed may be answering its
// calls: one that is installed, or one a call in flight may be installing.
func (p *ptraceContext) seccompLive() bool {
	return p.lookups.seccompOn || len(p.lookups.seccompPending) > 0
}

// noteSeccompInstall runs at the entry of a call that installs a filter.
func (p *ptraceContext) noteSeccompInstall(pid int, positiveIsFailure bool) {
	if p.lookups.seccompPending == nil {
		p.lookups.seccompPending = make(map[int]bool)
	}
	p.lookups.seccompPending[pid] = positiveIsFailure
}

// SECCOMP_FILTER_FLAG_TSYNC and SECCOMP_FILTER_FLAG_NEW_LISTENER of seccomp(2).
const (
	seccompFilterFlagTSYNC       = 1
	seccompFilterFlagNewListener = 8
)

// noteSeccompInstallExit runs at the exit of seccomp(2) and prctl(2): a call that
// was installing a filter and returned 0 installed it (seccomp(2) with
// SECCOMP_FILTER_FLAG_TSYNC returns a thread id when it failed to sync); one that
// failed (EFAULT from a feature probe with a null filter) installed none.
func (p *ptraceContext) noteSeccompInstallExit(pid int, ret int64) {
	positiveIsFailure, pending := p.lookups.seccompPending[pid]
	if !pending {
		return
	}
	delete(p.lookups.seccompPending, pid)
	// An errno is a failed install. A positive return is a failed TSYNC's thread
	// id, or, for a call that asked for a listener, its descriptor: a filter
	// installed.
	if ret >= 0 && !(ret > 0 && positiveIsFailure) {
		p.lookups.seccompOn = true
	}
}

// sameAddressSpace asks the kernel (kcmp, KCMP_VM) whether two tasks share one
// address space.
func sameAddressSpace(a, b int) (bool, error) {
	const kcmpVM = 1
	r, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), kcmpVM, 0, 0, 0) //nolint:gosec // task ids
	if errno != 0 {
		return false, errno
	}
	return r == 0, nil
}

// kcmp types for the cwd and the descriptor table.
const (
	kcmpFiles = 2
	kcmpFS    = 3
)

// sharesResource asks the kernel whether two tasks share one cwd (KCMP_FS) or one
// descriptor table (KCMP_FILES); where it cannot answer, the clone flags kept at
// the entry stop stand, and unknown flags are taken as sharing.
func sharesResource(a, b, kind int, flags uint64, haveFlags bool, bit uint64) bool {
	r, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), uintptr(kind), 0, 0, 0) //nolint:gosec // task ids
	if errno == 0 {
		return r == 0
	}
	return !haveFlags || flags&bit != 0
}

// dropCloneFlags forgets the flags kept for a clone call at its exit stop: a clone
// that made no child (a failed clone3 feature probe) leaves nothing behind for the
// next call to find.
func (p *ptraceContext) dropCloneFlags(pid int) {
	delete(p.lookups.cloneFlags, pid)
	delete(p.lookups.mutableFlags, pid)
}

// joinVMPeers puts child in the set of everything parent shares memory with,
// parent included.
func (p *ptraceContext) joinVMPeers(parent, child int) {
	if p.lookups.vmPeers == nil {
		p.lookups.vmPeers = make(map[int]map[int]bool)
	}
	add := func(a, b int) {
		if p.lookups.vmPeers[a] == nil {
			p.lookups.vmPeers[a] = make(map[int]bool)
		}
		p.lookups.vmPeers[a][b] = true
	}
	members := make([]int, 1, 1+len(p.lookups.vmPeers[parent]))
	members[0] = parent
	for q := range p.lookups.vmPeers[parent] {
		members = append(members, q)
	}
	for _, m := range members {
		add(m, child)
		add(child, m)
		p.bumpVMEpoch(m)
	}
	p.bumpVMEpoch(child)
}

// bumpVMEpoch records that the sharing set of group g changed.
func (p *ptraceContext) bumpVMEpoch(g int) {
	if p.lookups.vmEpoch == nil {
		p.lookups.vmEpoch = make(map[int]uint64)
	}
	p.lookups.vmEpoch[g]++
}

// vmEpochOf is how many times the sharing set of pid's group has changed. A buffer
// call is trusted only if it has not changed since the call's entry stop, and only
// the group's own set counts: an unrelated worker's vfork moves nothing here.
func (p *ptraceContext) vmEpochOf(pid int) uint64 {
	return p.lookups.vmEpoch[p.tgidOf(pid)]
}

// leaveVMPeers takes a group out of every set it was in: it has a memory of its
// own (an exec) or none (its end).
func (p *ptraceContext) leaveVMPeers(tgid int) {
	for q := range p.lookups.vmPeers[tgid] {
		// A peer that shared a buffer at a call's entry and is gone at its exit
		// could have written it in between: the epoch of each group it shared with
		// moves when it leaves.
		p.bumpVMEpoch(q)
		delete(p.lookups.vmPeers[q], tgid)
		if len(p.lookups.vmPeers[q]) == 0 {
			delete(p.lookups.vmPeers, q)
		}
	}
	delete(p.lookups.vmPeers, tgid)
	p.bumpVMEpoch(tgid)
}
