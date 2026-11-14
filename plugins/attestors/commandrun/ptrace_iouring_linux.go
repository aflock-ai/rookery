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
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// EnvVarPtraceIOUring chooses what the ptrace tracer does with io_uring
// (#15627). io_uring's reads, writes and opens are submission entries in
// memory the tracee shares with the kernel, never syscalls, so ptrace cannot
// record them (with SQPOLL the build does not even enter the kernel).
//
//	deny (default)  io_uring_setup, io_uring_enter and io_uring_register fail
//	                with ENOSYS, as on a kernel without io_uring (RHEL 8's
//	                4.18); liburing and every runtime that uses it fall back
//	                to ordinary syscalls the tracer records. enter, register
//	                and an mmap of a ring (EACCES) are refused too, so a ring
//	                the build did not set up here (inherited, or passed over a
//	                socket) cannot be driven, SQPOLL included. An inherited
//	                ring is counted in io-uring-untraced in every mode, as
//	                is one that arrives by descriptor passing (SCM_RIGHTS,
//	                pidfd_getfd), which nothing can refuse.
//	allow           io_uring_setup runs, and every ring set up and every
//	                io_uring_enter or io_uring_register that succeeds is
//	                counted in the io-uring-untraced gap.
const EnvVarPtraceIOUring = "CILOCK_PTRACE_IOURING"

// ptraceIOUringDenied reads EnvVarPtraceIOUring: true unless it says allow.
func ptraceIOUringDenied() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarPtraceIOUring)))
	switch v {
	case "", "deny":
		return true
	case "allow":
		return false
	}
	log.Warnf("cilock-trace: %s=%q is neither deny nor allow; denying io_uring", EnvVarPtraceIOUring, v)
	return true
}

// ioUringEntry handles the entry stop of io_uring_setup, io_uring_enter and
// io_uring_register. Denied, the call is skipped here (its number replaced by
// -1, so the kernel runs nothing) and its exit stop returns -ENOSYS
// (ioUringExit). A skip the kernel would not take leaves the call to run,
// and its exit then counts it as untraced.
func (p *ptraceContext) ioUringEntry(pid int, regs unix.PtraceRegs, errno unix.Errno) {
	if !p.denyIOUring {
		return
	}
	if err := skipSyscall(pid, regs); err != nil {
		log.Warnf("cilock-trace: could not refuse an io_uring syscall in pid %d (%v); it is counted untraced if it runs", pid, err)
		return
	}
	if p.ioUringSkipped == nil {
		p.ioUringSkipped = make(map[int]unix.Errno)
	}
	p.ioUringSkipped[pid] = errno
}

// ioUringExit handles the exit stop of a skipped io_uring_setup, and of every
// io_uring syscall that ran. It reports whether the stop was a skip's.
func (p *ptraceContext) ioUringExit(pid int, regs unix.PtraceRegs) bool {
	if errno, ok := p.ioUringSkipped[pid]; ok {
		delete(p.ioUringSkipped, pid)
		if err := setSyscallReturn(pid, regs, -int64(errno)); err != nil {
			// The kernel ran nothing, but the tracee sees whatever the
			// register held and may take it as success: counted.
			log.Warnf("cilock-trace: could not return ENOSYS to pid %d's io_uring syscall (%v)", pid, err)
			p.ioUringUntraced++
			return true
		}
		p.ioUringDeniedCount++
		return true
	}
	switch getSyscallId(regs) {
	case unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER:
		// Counted whatever it returned: an enter on an SQPOLL ring can have
		// handed the kernel work and still report an error.
		p.ioUringUntraced++
	case unix.SYS_RECVMSG, unix.SYS_RECVMMSG, unix.SYS_PIDFD_GETFD, sysSocketcall:
		p.passExit(pid)
	case sysMmap:
		// Allowed: a mapped ring is one the build can drive with no syscall
		// at all (SQPOLL). The fd is re-read at exit, so an mmap of anything
		// else is not counted.
		if r := getSyscallReturn(regs); (r >= 0 || r < -4095) && p.isIOUringFD(pid, int(getSyscallArgs(regs)[4])) { //nolint:gosec // an fd register
			p.ioUringUntraced++
		}
	}
	return false
}

// ioUringInode is how /proc/<pid>/fd names an io_uring instance.
const ioUringInode = "anon_inode:[io_uring]"

// isIOUringFD reports whether fd in pid is an io_uring instance.
func (p *ptraceContext) isIOUringFD(pid, fd int) bool {
	return fd >= 0 && p.resolveFD(pid, fd) == ioUringInode
}

// notePassEntry runs at the entry stop of a call that can install a
// descriptor from outside the trace (recvmsg, recvmmsg, pidfd_getfd, 386
// socketcall). A descriptor mutation already in flight in a task sharing the
// table may replace what the call installs, so the call starts dirty.
func (p *ptraceContext) notePassEntry(pid int) {
	if p.pendingPasses == nil {
		p.pendingPasses = make(map[int]bool)
	}
	p.pendingPasses[pid] = len(p.fdMutationsInFlight(pid)) > 0
	if p.passTables == nil {
		p.passTables = make(map[int]map[int]fdFile)
	}
	p.passTables[pid] = regularFDs(pid)
}

// passExit handles the exit stop of a descriptor-passing call. Its return is
// not consulted: recvmsg can install SCM_RIGHTS descriptors and then fail
// with EFAULT writing msg_flags or msg_controllen back (Codex on #15652), so
// an error return proves nothing was installed.
func (p *ptraceContext) passExit(pid int) {
	dirty, entered := p.pendingPasses[pid]
	before := p.passTables[pid]
	delete(p.pendingPasses, pid)
	delete(p.passTables, pid)
	if p.passMayHaveLandedARing(pid, dirty, entered) {
		p.ioUringUntraced++
	}
	p.filesReceived += filesPassedIn(before, regularFDs(pid), entered, dirty)
}

// fdStat stats a /proc/<pid>/fd entry (a test replaces it).
var fdStat = unix.Stat

// fdFile is a regular file a descriptor names, by device and inode number.
type fdFile struct{ dev, ino uint64 }

// regularFDs is the regular files pid's descriptor table holds, by
// descriptor; nil when the table cannot be read.
func regularFDs(pid int) map[int]fdFile {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	names, err := d.Readdirnames(-1)
	// The directory's own descriptor is in the list when pid is this
	// process (a test), and is closed below: it is no descriptor of the
	// task's.
	own := -1
	if pid == os.Getpid() {
		own = int(d.Fd()) //nolint:gosec // a descriptor number
	}
	_ = d.Close()
	if err != nil {
		return nil
	}
	out := make(map[int]fdFile, len(names))
	for _, name := range names {
		fd, err := strconv.Atoi(name)
		if err != nil || fd == own {
			continue
		}
		var st unix.Stat_t
		if fdStat(dir+"/"+name, &st) != nil {
			// Closed after the directory read, or unreadable: what it named
			// is unknown, never "no regular file" (Codex on #19606).
			return nil
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		out[fd] = fdFile{uint64(st.Dev), st.Ino} //nolint:unconvert // Dev's width differs by arch
	}
	return out
}

// filesPassedIn is how many regular files a descriptor-passing call may have
// handed the task: each descriptor naming a regular file after the call that
// named no file, or another one, before it. A call whose entry was not seen
// or whose table could not be read either side counts one: a received file
// cannot be ruled out. So does a dirty call (a task sharing the table entered
// a close, close_range, dup2 or dup3 during it, or had one in flight at its
// entry): that task could have read a received file and closed it before the
// exit read the table (Codex on #19606). A task sharing the table that opened
// a file meanwhile is counted too; that leaves coverage incomplete, never a
// receipt missed.
func filesPassedIn(before, after map[int]fdFile, entered, dirty bool) uint64 {
	if !entered || before == nil || after == nil {
		return 1
	}
	var n uint64
	for fd, f := range after {
		if b, ok := before[fd]; !ok || b != f {
			n++
		}
	}
	if dirty && n == 0 {
		return 1
	}
	return n
}

// passMayHaveLandedARing decides, at the exit stop of a descriptor-passing
// call, whether it may have handed pid an io_uring instance. A ring that
// arrives this way, set up outside with IORING_SETUP_NO_MMAP|SQPOLL over
// shared memory, needs no io_uring syscall and no mmap of the ring, so its
// arrival is all the tracer can see (Codex on #15652). The descriptor table
// is read after the call, and a task sharing it can close or replace the
// received ring first; so the call also counts when such a task entered a
// close, close_range, dup2 or dup3 between this call's entry and exit
// (noteFDMutation marks it dirty), when no entry was seen, and when the
// table cannot be read. It may count a ring twice or count none that came;
// that leaves coverage incomplete, and it never misses one.
func (p *ptraceContext) passMayHaveLandedARing(pid int, dirty, entered bool) bool {
	return dirty || !entered || p.holdsIOUring(pid)
}

// holdsIOUring reports whether pid has an io_uring instance open.
func (p *ptraceContext) holdsIOUring(pid int) bool {
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return true // unreadable: assume the worst, it is only a count
	}
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && p.isIOUringFD(pid, fd) {
			return true
		}
	}
	return false
}

// countInheritedRings counts, at the root's post-exec stop, the io_uring
// instances it inherited open. Its mmap of one is refused or counted
// (ioUringExit), but a ring set up with IORING_SETUP_NO_MMAP over memory a
// process outside the trace shares with the build needs no mmap of the ring
// at all, so an inherited ring is counted untraced in every mode.
func (p *ptraceContext) countInheritedRings(pid int) {
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		// Unknown: an inherited ring cannot be ruled out (Codex on #15652).
		p.ioUringUntraced++
		return
	}
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && p.isIOUringFD(pid, fd) {
			p.ioUringUntraced++
		}
	}
}

// resolvePassInFlight runs when tid is gone without reaching its
// descriptor-passing call's exit stop: reaped, replaced by a sibling's exec,
// or still inside the call when the trace ends. recvmmsg can install one
// received file and block for the next message while a sibling reads the
// file and calls exit_group, which skips the exit stop (Codex on #19606).
// The table after the call is never read, so the call counts the receipt it
// cannot rule out, once: it may report a file that was never received, and
// never misses one.
func (p *ptraceContext) resolvePassInFlight(tid int) {
	if _, inside := p.pendingPasses[tid]; !inside {
		return
	}
	delete(p.pendingPasses, tid)
	delete(p.passTables, tid)
	p.filesReceived++
}

// drainPassesInFlight resolves every passing call still open when the trace
// ends (resolvePassInFlight).
func (p *ptraceContext) drainPassesInFlight() {
	for tid := range p.pendingPasses {
		p.resolvePassInFlight(tid)
	}
}
