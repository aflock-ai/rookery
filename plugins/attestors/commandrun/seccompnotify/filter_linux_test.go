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

package seccompnotify

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// run interprets the three instruction forms buildFilter emits against a
// synthetic seccomp_data{nr, arch}. It is the reference the kernel's verdict
// is compared with on a worker; here it checks the program's logic.
func run(t *testing.T, f []unix.SockFilter, arch, nr uint32) uint32 {
	t.Helper()
	var acc uint32
	for pc := 0; pc < len(f); pc++ {
		in := f[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			switch in.K {
			case offNR:
				acc = nr
			case offArch:
				acc = arch
			default:
				t.Fatalf("pc %d loads offset %d", pc, in.K)
			}
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if acc == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if acc&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("pc %d unknown opcode %#x", pc, in.Code)
		}
	}
	t.Fatal("program fell off the end")
	return 0
}

func TestNativeFilterTrapsExactlyTheTable(t *testing.T) {
	a := nativeABI()
	f, err := Filter()
	if err != nil {
		t.Fatal(err)
	}
	trapped := map[uint32]bool{}
	for _, e := range a.trap {
		trapped[e.nr] = true
		if got := run(t, f, a.audit, e.nr); got != unix.SECCOMP_RET_USER_NOTIF {
			t.Errorf("%s (%d): verdict %#x, want USER_NOTIF", e.name, e.nr, got)
		}
	}
	// Every other native syscall number is allowed: no false traps, which
	// would slow the build, and no gaps in the table from the other side.
	for nr := uint32(0); nr < 600; nr++ {
		if trapped[nr] {
			continue
		}
		if got := run(t, f, a.audit, nr); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("nr %d: verdict %#x, want ALLOW", nr, got)
		}
	}
}

func TestForeignABIIsNotifiedWholesale(t *testing.T) {
	a := nativeABI()
	f, err := Filter()
	if err != nil {
		t.Fatal(err)
	}
	foreign := uint32(unix.AUDIT_ARCH_ARM)
	if a.audit == unix.AUDIT_ARCH_ARM {
		foreign = unix.AUDIT_ARCH_I386
	}
	for _, nr := range []uint32{0, 3, 5, 295, 322} { // read, open, openat... on i386; none is in the native table
		if got := run(t, f, foreign, nr); got != unix.SECCOMP_RET_USER_NOTIF {
			t.Errorf("foreign ABI nr %d: verdict %#x, want USER_NOTIF (compat is a named gap, never a silent allow)", nr, got)
		}
	}
}

func TestX32NumbersAreNotifiedOnAmd64(t *testing.T) {
	a := nativeABI()
	if !a.x32 {
		t.Skip("x32 exists on amd64 only")
	}
	f, _ := Filter()
	// An x32 read would otherwise be allowed (and x32 open is not in the table).
	for _, nr := range []uint32{x32SyscallBit | 0, x32SyscallBit | 2, x32SyscallBit | 257} {
		if got := run(t, f, a.audit, nr); got != unix.SECCOMP_RET_USER_NOTIF {
			t.Errorf("x32 nr %#x: verdict %#x, want USER_NOTIF", nr, got)
		}
	}
}

func TestTableIsWellFormed(t *testing.T) {
	a := nativeABI()
	names := map[string]bool{}
	nrs := map[uint32]bool{}
	for _, e := range a.trap {
		if names[e.name] || nrs[e.nr] {
			t.Errorf("duplicate entry %s/%d", e.name, e.nr)
		}
		names[e.name], nrs[e.nr] = true, true
	}
	for _, must := range []string{"openat", "openat2", "execve", "execveat", "newfstatat", "statx", "readlinkat", "getdents64", "io_uring_setup"} {
		if !names[must] {
			t.Errorf("table lacks %s", must)
		}
	}
	legacy := []string{"open", "creat", "stat", "lstat", "access", "readlink", "getdents"}
	for _, l := range legacy {
		if a.audit == unix.AUDIT_ARCH_AARCH64 && names[l] {
			t.Errorf("arm64 has no %s", l)
		}
		if a.audit == unix.AUDIT_ARCH_X86_64 && !names[l] {
			t.Errorf("amd64 table lacks legacy %s", l)
		}
	}
	if got := TrappedNames(); !slices.Contains(got, "openat") {
		t.Errorf("TrappedNames missing openat: %v", got)
	}
}

func TestBuildFilterRefusesBadTables(t *testing.T) {
	if _, err := buildFilter(abi{audit: 1}); err == nil {
		t.Error("empty table accepted")
	}
	big := abi{audit: 1}
	for i := 0; i < 256; i++ {
		big.trap = append(big.trap, syscallEntry{"x", uint32(i)})
	}
	if _, err := buildFilter(big); err == nil {
		t.Error("table past the 8-bit jump range accepted")
	}
}
