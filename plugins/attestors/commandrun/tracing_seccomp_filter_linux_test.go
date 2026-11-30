// jade:ring local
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
	"sort"
	"testing"

	"golang.org/x/sys/unix"
)

// The filter traps what handleSyscall records, no more and no less: every
// case of handleSyscall's switch has an entry in ptraceTrapSyscalls, and every
// entry is a case there. A case added to the handler without an entry would
// never stop under the filter, and so would never be recorded.
func TestSeccompTrapListIsHandleSyscallsCases(t *testing.T) {
	cases := handleSyscallCaseNames(t)
	listed := map[string]bool{}
	for _, s := range ptraceTrapSyscalls() {
		if listed[s.name] {
			t.Errorf("ptraceTrapSyscalls lists %s twice", s.name)
		}
		listed[s.name] = true
	}
	var missing, extra []string
	for n := range cases {
		if !listed[n] {
			missing = append(missing, n)
		}
	}
	for n := range listed {
		if !cases[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("handleSyscall has cases ptraceTrapSyscalls does not trap, so under the seccomp filter they would never be recorded: %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("ptraceTrapSyscalls traps syscalls handleSyscall has no case for: %v", extra)
	}
}

// runSeccompFilter interprets the subset of classic BPF buildSeccompFilter
// emits against one seccomp_data. A jump or a load outside the program or the
// data fails the test, as the kernel's verifier would refuse the program.
func runSeccompFilter(t *testing.T, prog []unix.SockFilter, arch, nr uint32, args [6]uint64) uint32 {
	t.Helper()
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], nr)
	binary.LittleEndian.PutUint32(data[4:], arch)
	for i, a := range args {
		binary.LittleEndian.PutUint64(data[16+8*i:], a)
	}
	var acc uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		var take bool
		switch in.Code {
		case bpfLoadAbs:
			if int(in.K)+4 > len(data) {
				t.Fatalf("instruction %d loads offset %d, outside seccomp_data", pc, in.K)
			}
			acc = binary.LittleEndian.Uint32(data[in.K:])
			continue
		case bpfRet:
			return in.K
		case bpfJeq:
			take = acc == in.K
		case bpfJge:
			take = acc >= in.K
		case bpfJset:
			take = acc&in.K != 0
		default:
			t.Fatalf("instruction %d uses opcode %#x the interpreter does not know", pc, in.Code)
		}
		if take {
			pc += int(in.Jt)
		} else {
			pc += int(in.Jf)
		}
	}
	t.Fatal("filter fell off its end without returning")
	return 0
}

const testAuditArchX8664 = 0xc000003e

// What each conditional entry's handler records, and what it ignores. The
// table is the handler's own conditions (handleSyscall's mmap, mprotect and
// prctl cases), written out again here so a check that drifted from the
// handler fails.
var seccompConditional = map[string]struct{ recorded, ignored [][6]uint64 }{
	"mmap": {
		recorded: [][6]uint64{
			{0, 4096, unix.PROT_READ, unix.MAP_SHARED, 3},
			{0, 4096, unix.PROT_READ, unix.MAP_PRIVATE, 0},
			// fd is an int: only the low word is the descriptor.
			{0, 4096, unix.PROT_READ, unix.MAP_SHARED, 0xffffffff00000003},
		},
		ignored: [][6]uint64{
			{0, 4096, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, 0xffffffffffffffff},
			{0, 4096, unix.PROT_READ | unix.PROT_WRITE, unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, 0x00000000ffffffff},
		},
	},
	"mprotect": {
		recorded: [][6]uint64{{0, 0, unix.PROT_READ | unix.PROT_EXEC}, {0, 0, unix.PROT_EXEC}},
		ignored:  [][6]uint64{{0, 0, unix.PROT_READ | unix.PROT_WRITE}, {0, 0, unix.PROT_NONE}},
	},
	"prctl": {
		recorded: [][6]uint64{{unix.PR_SET_NAME}, {unix.PR_SET_DUMPABLE}, {unix.PR_SET_NO_NEW_PRIVS, 1},
			{unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER}, {0xdead00000000 | unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_STRICT}},
		ignored: [][6]uint64{{unix.PR_GET_DUMPABLE}, {unix.PR_SET_PDEATHSIG, 9}},
	},
	"fcntl": {
		recorded: [][6]uint64{{3, unix.F_DUPFD, 10}, {3, unix.F_DUPFD_CLOEXEC}, {3, 0xbeef00000000 | unix.F_DUPFD_CLOEXEC}},
		ignored:  [][6]uint64{{3, unix.F_GETFL}, {3, unix.F_SETFD, unix.FD_CLOEXEC}, {3, unix.F_GETFD}},
	},
}

func TestSeccompFilterTrapsTheListAndAllowsTheRest(t *testing.T) {
	list := ptraceTrapSyscalls()
	prog, err := buildSeccompFilter(testAuditArchX8664, true, list)
	if err != nil {
		t.Fatal(err)
	}
	ret := func(nr uint64, args [6]uint64) uint32 {
		return runSeccompFilter(t, prog, testAuditArchX8664, uint32(nr), args) //nolint:gosec // a test syscall number
	}
	trapped := 0
	for _, s := range list {
		if s.nr > 0xffffffff {
			continue // a placeholder for a syscall this ABI does not have
		}
		trapped++
		cond, conditional := seccompConditional[s.name]
		if conditional != (s.check != nil) {
			t.Errorf("%s: the entry's argument check and this test's table disagree on whether it is conditional", s.name)
		}
		if !conditional {
			// Unconditional: whatever the arguments are.
			for _, args := range [][6]uint64{{}, {^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}} {
				if got := ret(s.nr, args); got != unix.SECCOMP_RET_TRACE|seccompTrapNative {
					t.Errorf("%s with %v returns %#x, want a trap marked native", s.name, args, got)
				}
			}
			continue
		}
		for _, args := range cond.recorded {
			if got := ret(s.nr, args); got != unix.SECCOMP_RET_TRACE|seccompTrapNative {
				t.Errorf("%s with %v is recorded by handleSyscall but the filter returns %#x", s.name, args, got)
			}
		}
		for _, args := range cond.ignored {
			if got := ret(s.nr, args); got != unix.SECCOMP_RET_ALLOW {
				t.Errorf("%s with %v is ignored by handleSyscall but the filter returns %#x", s.name, args, got)
			}
		}
	}
	if trapped < 40 {
		t.Fatalf("only %d trap-list entries have a number on this architecture; the table is not what this test thinks", trapped)
	}
	// Every number the list does not name is allowed. Swept, not sampled:
	// a stray entry or a jump that lands one instruction off shows up here.
	named := map[uint64]bool{}
	for _, s := range list {
		named[s.nr] = true
	}
	for nr := uint64(0); nr < 1024; nr++ {
		if named[nr] {
			continue
		}
		if nr >= x32OnlyFirst && nr <= x32OnlyLast {
			// The x32 table's own numbers, which an old kernel runs from a
			// 64-bit syscall: 520 is x32's execve.
			if got := ret(nr, [6]uint64{}); got != unix.SECCOMP_RET_TRACE|seccompTrapForeign {
				t.Errorf("x32-only syscall %d returns %#x, want a trap marked foreign", nr, got)
			}
			continue
		}
		if got := ret(nr, [6]uint64{}); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("syscall %d is not in the trap list but the filter returns %#x", nr, got)
		}
	}
}

// Another ABI's numbers mean other syscalls, so every one traps and is
// marked: the tracer must not decode it as the native call with that number.
func TestSeccompFilterTrapsEveryForeignABISyscall(t *testing.T) {
	prog, err := buildSeccompFilter(testAuditArchX8664, true, ptraceTrapSyscalls())
	if err != nil {
		t.Fatal(err)
	}
	const want = unix.SECCOMP_RET_TRACE | seccompTrapForeign
	for nr := uint32(0); nr < 1024; nr++ {
		if got := runSeccompFilter(t, prog, 0x40000003 /* AUDIT_ARCH_I386 */, nr, [6]uint64{}); got != want {
			t.Fatalf("i386 syscall %d returns %#x, want a trap marked foreign", nr, got)
		}
		if got := runSeccompFilter(t, prog, testAuditArchX8664, x32SyscallBit|nr, [6]uint64{}); got != want {
			t.Fatalf("x32 syscall %d returns %#x, want a trap marked foreign", nr, got)
		}
	}
	// Without the x32 check (an arch that has no such ABI) a high number is
	// an unknown native syscall, allowed like any other the list omits.
	plain, err := buildSeccompFilter(testAuditArchX8664, false, ptraceTrapSyscalls())
	if err != nil {
		t.Fatal(err)
	}
	for _, nr := range []uint32{x32SyscallBit | 1, x32OnlyFirst, x32OnlyLast} {
		if got := runSeccompFilter(t, plain, testAuditArchX8664, nr, [6]uint64{}); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("with no x32 check, syscall number %#x returns %#x, want allow", nr, got)
		}
	}
}

// The builder refuses what the kernel would: a check too long for a one-byte
// jump, and a program over BPF_MAXINSNS.
func TestBuildSeccompFilterRefusesWhatCannotBeEncoded(t *testing.T) {
	long := func() []unix.SockFilter { return make([]unix.SockFilter, 256) }
	if _, err := buildSeccompFilter(testAuditArchX8664, true, []trappedSyscall{{name: "x", nr: 1, check: long}}); err == nil {
		t.Error("a 256-instruction check was accepted; its jump offset does not fit in a byte")
	}
	many := make([]trappedSyscall, unix.BPF_MAXINSNS)
	for i := range many {
		many[i] = trappedSyscall{name: "x", nr: uint64(i)} //nolint:gosec // an index
	}
	if _, err := buildSeccompFilter(testAuditArchX8664, true, many); err == nil {
		t.Error("a program over BPF_MAXINSNS was accepted")
	}
}

func TestSeccompFilterImageLayout(t *testing.T) {
	prog := []unix.SockFilter{retTrace, bpfJump(bpfJeq, 7, 1, 2)}
	img := seccompFilterImage(prog, 0x1000)
	if len(img) != 16+2*8 {
		t.Fatalf("image is %d bytes, want a 16-byte sock_fprog and two 8-byte instructions", len(img))
	}
	if got := binary.LittleEndian.Uint16(img[0:]); got != 2 {
		t.Errorf("len = %d", got)
	}
	if got := binary.LittleEndian.Uint64(img[8:]); got != 0x1010 {
		t.Errorf("filter pointer = %#x, want 0x1010", got)
	}
	if got := binary.LittleEndian.Uint16(img[24:]); got != bpfJeq {
		t.Errorf("second instruction's code = %#x, want %#x", got, bpfJeq)
	}
	if img[26] != 1 || img[27] != 2 || binary.LittleEndian.Uint32(img[28:]) != 7 {
		t.Errorf("second instruction encoded wrong: % x", img[24:32])
	}
}
