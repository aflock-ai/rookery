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
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

// EnvVarPtraceOpenat2 chooses what the ptrace tracer does with openat2
// (#14151, docs/design/planned/openat2-open-mode-proof.md D1). openat2's
// flags are a struct in tracee memory, not a register, so a racing thread can
// rewrite O_CREAT or O_TRUNC after the tracer reads them and before the
// kernel copies them: ptrace cannot prove a read-only openat2 created or
// truncated nothing.
//
//	deny (default)  openat2 fails with ENOSYS, as on a kernel before 5.6;
//	                a program falls back to openat, whose flags are a
//	                register the tracer records. Each refusal is counted in
//	                diagnostics.ptraceOpenat2Refused.
//	allow           openat2 runs and is recorded as before, with the
//	                creation and truncation caveat the syscalls-untraced
//	                gap states.
const EnvVarPtraceOpenat2 = "CILOCK_PTRACE_OPENAT2"

// ptraceOpenat2Denied reads EnvVarPtraceOpenat2: true unless it says allow.
func ptraceOpenat2Denied() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarPtraceOpenat2)))
	switch v {
	case "", "deny":
		return true
	case "allow":
		return false
	}
	log.Warnf("cilock-trace: %s=%q is neither deny nor allow; denying openat2", EnvVarPtraceOpenat2, v)
	return true
}

// openat2Entry handles openat2's entry stop when it is denied: the call is
// skipped (its number replaced by -1, so the kernel runs nothing) and its
// exit stop returns -ENOSYS (openat2Exit). It reports whether the call was
// skipped. A skip the kernel would not take (a tracer allowed to read
// registers but not to write them) must not let the call run under deny:
// the task is killed at this entry stop, and a task killed at a syscall's
// entry never runs that syscall (syscall_trace_enter skips it on a fatal
// signal). The stop is counted lost, so the run says what it stopped.
func (p *ptraceContext) openat2Entry(pid int, regs unix.PtraceRegs) bool {
	if !p.denyOpenat2 {
		return false
	}
	if err := skipSyscall(pid, regs); err != nil {
		log.Warnf("cilock-trace: could not refuse an openat2 in pid %d (%v); killing the task so it does not run", pid, err)
		_ = openat2Kill(pid)
		p.syscallStopsLost++
		return true
	}
	if p.openat2Skipped == nil {
		p.openat2Skipped = make(map[int]bool)
	}
	p.openat2Skipped[pid] = true
	return true
}

// openat2Kill kills the task stopped at a denied openat2 it cannot skip (a
// test replaces it).
var openat2Kill = func(pid int) error { return unix.Kill(pid, unix.SIGKILL) }

// openat2Exit handles the exit stop of a skipped openat2. It reports whether
// the stop was one.
func (p *ptraceContext) openat2Exit(pid int, regs unix.PtraceRegs) bool {
	if !p.openat2Skipped[pid] {
		return false
	}
	delete(p.openat2Skipped, pid)
	if err := setSyscallReturn(pid, regs, -int64(unix.ENOSYS)); err != nil {
		// The kernel opened nothing, but the tracee sees what the return
		// register held (the dirfd argument on arm64), not ENOSYS: what it
		// does next is not the refusal's. Not counted as one; counted lost.
		log.Warnf("cilock-trace: could not return ENOSYS to pid %d's openat2 (%v); counted lost", pid, err)
		p.syscallStopsLost++
		return true
	}
	p.openat2RefusedCount++
	return true
}
