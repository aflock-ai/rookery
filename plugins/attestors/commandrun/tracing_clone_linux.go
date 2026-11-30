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
	"encoding/binary"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// noteCloneEntry marks pid as inside a clone or clone3, at its entry stop.
func (p *ptraceContext) noteCloneEntry(pid int) {
	if p.clonesInFlight == nil {
		p.clonesInFlight = map[int]bool{}
	}
	p.clonesInFlight[pid] = true
}

// noteCloneExit runs at a clone's or clone3's exit stop. With
// PTRACE_O_TRACEFORK, TRACEVFORK and TRACECLONE set, the kernel reports every
// child it attaches as a fork, vfork or clone event stop of the caller, before
// the caller's exit stop (kernel/fork.c kernel_clone). A call that returns a
// child with no such event made a child the tracer is not attached to:
// CLONE_UNTRACED, however the caller set it (the flag register, a clone_args
// struct another thread rewrote after any read the tracer could make). That
// child and its descendants run outside the trace, the descendants-unobserved
// gap. The return value is the kernel's, so nothing here reads the caller's
// flags or memory, and nothing in the tracee is changed.
func (p *ptraceContext) noteCloneExit(pid int, regs unix.PtraceRegs) {
	inFlight := p.clonesInFlight[pid]
	delete(p.clonesInFlight, pid)
	child := getSyscallReturn(regs)
	if !inFlight || child <= 0 {
		return // no entry seen, an error, or the child's own return
	}
	p.countUntracedClone(pid, fmt.Sprintf("clone returned child %d with no ptrace event (CLONE_UNTRACED): the child runs outside the trace", child))
}

// resolveCloneInFlight runs when tid is gone without reaching its clone's
// exit stop: reaped, replaced by a sibling's exec, or still unresolved when
// the trace ends. A task can die inside clone after the kernel made its
// child: with CLONE_UNTRACED|CLONE_VFORK the caller waits in the call, and
// the child can SIGKILL it, which skips the exit stop. No fork, vfork or
// clone event came, so the tracer cannot tell an untraced child from none
// at all, and it counts the call as descendants-unobserved: it may report a
// gap that does not exist, and never misses one.
func (p *ptraceContext) resolveCloneInFlight(tid int) {
	if !p.clonesInFlight[tid] {
		return
	}
	delete(p.clonesInFlight, tid)
	p.countUntracedClone(tid, "task ended inside clone with no ptrace event; it may have made a CLONE_UNTRACED child that runs outside the trace")
}

// drainClonesInFlight resolves every clone still unresolved when the trace
// ends (resolveCloneInFlight). The traced root returns from the trace loop
// without being reaped there, so its entry is only resolved here.
func (p *ptraceContext) drainClonesInFlight() {
	for tid := range p.clonesInFlight {
		p.resolveCloneInFlight(tid)
	}
}

func (p *ptraceContext) countUntracedClone(tid int, detail string) {
	p.clonesUntraced++
	if p.processes == nil {
		return // no records to file it on (a bare context in a unit test)
	}
	procInfo := p.getProcInfo(tid)
	procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
		Syscall:   "clone",
		Detail:    detail,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// cloneArgsSizeVer0 is CLONE_ARGS_SIZE_VER0, the smallest struct clone_args
// clone3 accepts.
const cloneArgsSizeVer0 = 64

// cloneFlagsAtEntry is the flags a clone or clone3 asks for, read at its
// entry stop. clone takes them as its first argument. clone3 takes a pointer
// to struct clone_args, whose first field (u64 flags) holds them: read as
// flags, the pointer's own bits were recorded as namespace flags for every
// thread and child a glibc 2.34 program made. known is false for a clone3
// whose struct the tracer cannot read; the kernel fails such a call unless
// the memory appears in between, and its flags are not guessed at.
func (p *ptraceContext) cloneFlagsAtEntry(pid int, nr uint64, args []uintptr) (flags uint64, known bool) {
	if nr != unix.SYS_CLONE3 {
		return uint64(args[0]), true
	}
	// The kernel refuses a size below the struct's first version before it
	// reads anything (copy_clone_args_from_user), so such a call asks for
	// nothing; the bytes at its pointer are not a struct.
	if uint64(args[1]) < cloneArgsSizeVer0 {
		return 0, true
	}
	b, err := p.readTraceeBytes(pid, args[0], 8)
	if err != nil || len(b) != 8 {
		return 0, false
	}
	return binary.NativeEndian.Uint64(b), true
}
