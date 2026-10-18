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

//go:build linux && amd64

// Third review of #13462: the thread an openat is in is stopped at its exit
// stop, but a task sharing its descriptor table is not. A dup2 onto the new
// descriptor (after a dup that keeps the opened file) makes /proc/<pid>/fd/<n>
// name whatever that task chose, the entry-time path included. These tests
// drive the tracer's own syscall handlers with the stops a real trace would
// deliver, in each order, for every call that can replace or free a
// descriptor, and require the open to be counted unproven exactly when one of
// them could have touched its descriptor.

package commandrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// churnRegs is a syscall stop's registers as handleSyscall and
// handleSyscallExit read them on amd64.
func churnRegs(nr uint64, args ...uint64) unix.PtraceRegs {
	var r unix.PtraceRegs
	r.Orig_rax = nr
	for i, a := range args {
		switch i {
		case 0:
			r.Rdi = a
		case 1:
			r.Rsi = a
		case 2:
			r.Rdx = a
		}
	}
	return r
}

func TestOpenWhoseDescriptorASiblingCanReplaceIsUnproven(t *testing.T) {
	path := filepath.Join(t.TempDir(), "opened")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	// The descriptor the "kernel" returns: really open in this process, so
	// /proc/<pid>/fd/<n> names the file, as it would after a sibling's dup2
	// put the entry-time file back.
	fd, err := unix.Open(real, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	n := uint64(fd) //nolint:gosec // an open descriptor
	// A path buffer as large as the tracer's read, in this process's memory.
	buf := make([]byte, MAX_PATH_LEN+1)
	copy(buf, real)
	pathAddr := uint64(uintptr(unsafe.Pointer(&buf[0])))

	other := exec.Command("sleep", "60") // a task with its own descriptor table
	if err := other.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })

	pid := os.Getpid()
	const sib = 1<<22 + 17 // a thread of pid; only the tracer's bookkeeping knows it
	type mutation struct {
		name string
		regs unix.PtraceRegs
	}
	touching := []mutation{
		{"dup2 onto it", churnRegs(unix.SYS_DUP2, 0, n)},
		{"dup3 onto it", churnRegs(unix.SYS_DUP3, 0, n, 0)},
		{"close of it", churnRegs(unix.SYS_CLOSE, n)},
		{"close_range over it", churnRegs(unix.SYS_CLOSE_RANGE, n-1, n+1, 0)},
		// The kernel reads these as unsigned int: the upper 32 bits of the
		// register are dropped, so each of these touches n (fourth review).
		{"dup2 onto it, upper bits set", churnRegs(unix.SYS_DUP2, 0, 1<<32|n)},
		{"dup3 onto it, upper bits set", churnRegs(unix.SYS_DUP3, 0, 1<<32|n, 0)},
		{"close of it, upper bits set", churnRegs(unix.SYS_CLOSE, 1<<32|n)},
		{"close_range over it, upper bits set", churnRegs(unix.SYS_CLOSE_RANGE, 1<<32|n, 1<<32|n, 0)},
	}
	notTouching := []mutation{
		{"dup2 onto another", churnRegs(unix.SYS_DUP2, 0, n+1)},
		{"close of another", churnRegs(unix.SYS_CLOSE, n+1)},
		{"close_range below it", churnRegs(unix.SYS_CLOSE_RANGE, 0, n-1, 0)},
	}
	openEntry := churnRegs(unix.SYS_OPENAT, 1<<64-100, pathAddr, unix.O_RDONLY) // AT_FDCWD (-100) as the register holds it
	openExit := churnRegs(unix.SYS_OPENAT)
	openExit.Rax = n

	// run plays the stops in order; "mut" is the sibling's mutation entry,
	// "mutExit" its exit. It returns whether the open was counted unproven.
	run := func(t *testing.T, m mutation, mutator int, order ...string) bool {
		t.Helper()
		p := newDigestTestContext(t)
		p.threadGroup = map[int]int{pid: pid, sib: pid}
		mutExit := m.regs
		for _, step := range order {
			switch step {
			case "open":
				if err := p.handleSyscall(pid, openEntry); err != nil {
					t.Fatalf("openat entry: %v", err)
				}
			case "mut":
				if err := p.handleSyscall(mutator, m.regs); err != nil {
					t.Fatalf("%s entry: %v", m.name, err)
				}
			case "mutExit":
				p.handleSyscallExit(mutator, mutExit)
			case "openExit":
				p.handleSyscallExit(pid, openExit)
			}
		}
		if got := p.getProcInfo(pid).OpenedFiles; got == nil {
			t.Fatalf("the open was not recorded at all")
		}
		return p.namesUnproven != 0
	}

	for _, m := range touching {
		t.Run(m.name+", entered during the open", func(t *testing.T) {
			if !run(t, m, sib, "open", "mut", "openExit") {
				t.Error("a sibling call that could replace the descriptor ran during the open; the name was still taken from it")
			}
		})
		t.Run(m.name+", in flight when the open entered", func(t *testing.T) {
			if !run(t, m, sib, "mut", "open", "mutExit", "openExit") {
				t.Error("a sibling call in flight at the open's entry could replace the descriptor; the name was still taken from it")
			}
		})
		t.Run(m.name+", left before the open entered", func(t *testing.T) {
			if run(t, m, sib, "mut", "mutExit", "open", "openExit") {
				t.Error("a call that finished before the open began cannot touch its descriptor, but the open was counted unproven")
			}
		})
		t.Run(m.name+", in another descriptor table", func(t *testing.T) {
			unproven := run(t, m, other.Process.Pid, "open", "mut", "openExit")
			if !kcmpFilesWorks(pid, other.Process.Pid) {
				// The tracer learns that the tables differ only from
				// kcmp(KCMP_FILES), which a container's default seccomp
				// profile refuses (#13677). Not knowing, it must fail closed.
				if !unproven {
					t.Error("kcmp is refused here, so the tracer cannot know the tables differ, yet the open was trusted")
				}
				return
			}
			if unproven {
				t.Error("a task with its own descriptor table cannot touch this descriptor, but the open was counted unproven")
			}
		})
	}
	for _, m := range notTouching {
		t.Run(m.name, func(t *testing.T) {
			if run(t, m, sib, "open", "mut", "openExit") {
				t.Error("a call that cannot touch the returned descriptor made the open unproven")
			}
		})
	}
}

// kcmpFilesWorks reports whether kcmp(KCMP_FILES) answers for a and b here,
// the check sharesFDTable relies on before it trusts that two tasks have
// separate descriptor tables.
func kcmpFilesWorks(a, b int) bool {
	const kcmpFiles = 2
	_, _, e := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), kcmpFiles, 0, 0, 0)
	return e == 0
}
