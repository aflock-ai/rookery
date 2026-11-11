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

// Package seccompnotify records the files a command reads using seccomp user
// notification (seccomp_unotify(2)). It is NOT a security-grade tracer: the
// notification is entry-only, the path is read from tracee memory the tracee
// can still change, no return values are seen and nothing binds an exec to the
// bytes that ran. The recorder built on it is cache-key grade by construction
// (docs/design/planned/seccomp-notify-read-set-recorder.md, section 3).
//
// This file builds the classic BPF program. The program traps the path-taking
// syscalls of the native ABI with SECCOMP_RET_USER_NOTIF and allows the rest.
// Any syscall from an ABI it has no table for (the 32-bit compat ABI, or the
// x32 ABI on amd64) is notified too, so the recorder can name the blind spot
// as a gap and not silently let those calls through.
package seccompnotify

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// x32SyscallBit marks an x32 syscall number on amd64: AUDIT_ARCH_X86_64 is
// reported for it, but its numbers are not the native table's.
const x32SyscallBit = 0x40000000

// Offsets into struct seccomp_data.
const (
	offNR   = 0
	offArch = 4
)

// syscallEntry names one trapped syscall so a gap or a log line can say which.
type syscallEntry struct {
	name string
	nr   uint32
}

// abi describes the native syscall ABI the filter is built for.
type abi struct {
	audit uint32         // AUDIT_ARCH_* of the native ABI
	x32   bool           // amd64: numbers with x32SyscallBit belong to another ABI
	trap  []syscallEntry // syscalls notified, then continued
}

func stmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func jump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// buildFilter assembles the program for a. Layout:
//
//	LD arch; JEQ native (skip 1); RET NOTIF      foreign ABI: notify everything
//	LD nr; [JSET x32 -> NOTIF]                   amd64 only
//	JEQ trap[i] -> NOTIF  (one per syscall)
//	RET ALLOW; RET NOTIF
func buildFilter(a abi) ([]unix.SockFilter, error) {
	if len(a.trap) == 0 {
		return nil, errors.New("seccompnotify: empty trap table")
	}
	const (
		ld    = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset  = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret   = unix.BPF_RET | unix.BPF_K
		notif = unix.SECCOMP_RET_USER_NOTIF
		allow = unix.SECCOMP_RET_ALLOW
	)
	n := len(a.trap)
	head := 4 // LD arch, JEQ, RET, LD nr
	if a.x32 {
		head++
	}
	notifIdx := head + n + 1
	// Conditional jumps carry an 8-bit offset.
	if notifIdx-head > 255 {
		return nil, fmt.Errorf("seccompnotify: %d trapped syscalls exceed the 8-bit BPF jump range", n)
	}
	f := make([]unix.SockFilter, 0, notifIdx+1)
	f = append(f,
		stmt(ld, offArch),
		jump(jeq, a.audit, 1, 0),
		stmt(ret, notif),
		stmt(ld, offNR),
	)
	if a.x32 {
		f = append(f, jump(jset, x32SyscallBit, uint8(notifIdx-len(f)-1), 0))
	}
	for _, e := range a.trap {
		f = append(f, jump(jeq, e.nr, uint8(notifIdx-len(f)-1), 0))
	}
	f = append(f, stmt(ret, allow), stmt(ret, notif))
	return f, nil
}

// Filter returns the program for the native ABI of this build.
func Filter() ([]unix.SockFilter, error) { return buildFilter(nativeABI()) }

// TrappedNames lists the syscalls the native filter notifies, for diagnostics
// and for the table-completeness check.
func TrappedNames() []string {
	t := nativeABI().trap
	out := make([]string, len(t))
	for i, e := range t {
		out[i] = e.name
	}
	return out
}
