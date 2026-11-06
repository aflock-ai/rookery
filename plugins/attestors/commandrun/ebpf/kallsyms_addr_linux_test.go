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

package ebpf

import (
	"os"
	"path/filepath"
	"testing"
)

// The mount_lock address proves mount crossings (#13623), so every way the
// file can fail to name exactly one kernel data symbol must yield 0, which
// leaves those names unproven rather than read through a wrong pointer.
// knl70 is the section markers of tracebench-1's 7.0.0-1014-aws, as its
// /proc/kallsyms types them (#15544).
const knl70 = "ffffffff83200000 T _stext\nffffffff8489ea28 T _etext\nffffffff84a00000 D __start_rodata\n" +
	"ffffffff85a06000 T __end_rodata\nffffffff85c00000 T _sdata\nffffffff860d62c0 T _edata\n" +
	"ffffffff86668000 B __bss_start\nffffffff86c00000 B __bss_stop\n"

func TestKallsymsAddrNamesOnlyOneVisibleKernelDataSymbol(t *testing.T) {
	for _, c := range []struct {
		name, file string
		want       uint64
	}{
		{"data symbol", "ffffffff81000000 T _stext\nffffffff8a1b2c40 b mount_lock\n", 0xffffffff8a1b2c40},
		{"hidden by kptr_restrict", "0000000000000000 b mount_lock\n", 0},
		{"absent", "ffffffff81000000 T _stext\n", 0},
		{"module symbol", "ffffffffc0001000 b mount_lock\t[evil]\n", 0},
		{"a function, not data", "ffffffff81000000 T mount_lock\n", 0},
		{"ambiguous", "ffffffff8a1b2c40 b mount_lock\nffffffff8a1b2d40 d mount_lock\n", 0},
		{"prefix only", "ffffffff8a1b2c40 b mount_lock_extra\n", 0},
		// 7.0 (#15544) prints every .data symbol as T or t, so there the
		// address, inside the kernel's data or bss, is what says data.
		{"7.0 data typed T", knl70 + "ffffffff85c0b840 T mount_lock\n", 0xffffffff85c0b840},
		{"7.0 static data typed t", knl70 + "ffffffff85c0b840 t mount_lock\n", 0xffffffff85c0b840},
		{"7.0 bss", knl70 + "ffffffff86668040 B mount_lock\n", 0xffffffff86668040},
		{"7.0 a function", knl70 + "ffffffff83300000 T mount_lock\n", 0},
		{"7.0 rodata", knl70 + "ffffffff84a00040 T mount_lock\n", 0},
		{"7.0 at _edata", knl70 + "ffffffff860d62c0 T mount_lock\n", 0},
		{"7.0 at __bss_stop", knl70 + "ffffffff86c00000 T mount_lock\n", 0},
		{"7.0 ambiguous", knl70 + "ffffffff85c0b840 T mount_lock\nffffffff85c0b880 t mount_lock\n", 0},
		{"7.0 data without _edata", "ffffffff85c00000 T _sdata\nffffffff85c0b840 T mount_lock\n", 0},
		{"7.0 past __bss_stop", knl70 + "ffffffffc0002000 T mount_lock\n", 0},
		{"7.0 below _stext", knl70 + "ffffffff81000000 T mount_lock\n", 0},
		{"7.0 hidden by kptr_restrict", knl70 + "0000000000000000 T mount_lock\n", 0},
		{"7.0 markers hidden", "0000000000000000 T _sdata\n0000000000000000 T _edata\nffffffff85c0b840 T mount_lock\n", 0},
	} {
		p := filepath.Join(t.TempDir(), "kallsyms")
		if err := os.WriteFile(p, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := kallsymsAddr(p, "mount_lock"); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if got := kallsymsAddr(filepath.Join(t.TempDir(), "missing"), "mount_lock"); got != 0 {
		t.Errorf("unreadable file: got %#x", got)
	}
}

// simple_dname's address tells the open hook's kprobe that a dentry is named
// the way alloc_file_pseudo's files are (memfd, shmem): d_path calls it, and
// a kprobe cannot call d_path. Only one core-kernel function named exactly
// that may match; anything else yields 0, and such an open then gets no
// stashed name rather than one this walk only guessed.
func TestKallsymsTextAddrNamesOnlyOneKernelFunction(t *testing.T) {
	for _, c := range []struct {
		name, file string
		want       uint64
	}{
		{"function", "ffffffff81000000 T _stext\nffffffff81400000 T simple_dname\nffffffff82000000 T _etext\n", 0xffffffff81400000},
		{"static function", "ffffffff81400000 t simple_dname\n", 0xffffffff81400000},
		{"no markers, typed T", "ffffffff81400000 T simple_dname\n", 0xffffffff81400000},
		{"hidden by kptr_restrict", "0000000000000000 T simple_dname\n", 0},
		{"absent", "ffffffff81000000 T _stext\n", 0},
		{"module symbol", "ffffffffc0001000 t simple_dname\t[evil]\n", 0},
		{"data, not a function", "ffffffff8a1b2c40 d simple_dname\n", 0},
		{"ambiguous", "ffffffff81400000 T simple_dname\nffffffff81400100 t simple_dname\n", 0},
		{"prefix only", "ffffffff81400000 T simple_dname_extra\n", 0},
		// 7.0 types data T as well (#15544): there the text range decides.
		{"7.0 function", knl70 + "ffffffff83300000 T simple_dname\n", 0xffffffff83300000},
		{"7.0 data typed T", knl70 + "ffffffff85c0b840 T simple_dname\n", 0},
		{"7.0 at _etext", knl70 + "ffffffff8489ea28 T simple_dname\n", 0},
		{"7.0 below _stext", knl70 + "ffffffff81000000 T simple_dname\n", 0},
	} {
		p := filepath.Join(t.TempDir(), "kallsyms")
		if err := os.WriteFile(p, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := kallsymsTextAddr(p, "simple_dname"); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if got := kallsymsTextAddr(filepath.Join(t.TempDir(), "missing"), "simple_dname"); got != 0 {
		t.Errorf("unreadable file: got %#x", got)
	}
}
