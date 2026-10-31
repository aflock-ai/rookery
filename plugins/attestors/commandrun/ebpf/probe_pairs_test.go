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
	"slices"
	"testing"
)

// #15543: the openat entry kprobe only stashes; the event leaves the kernel
// from the return probe. An entry that attached beside a return that did not
// (both the tracefs and the PMU attach refused) records nothing for that
// syscall, while the consumer reported openat attached. unpairedEntries names
// those entries so Open can refuse an openat pair and say which other pair it
// lost.
func TestUnpairedEntries(t *testing.T) {
	progs := []string{
		"kprobe_openat_x64", "kretprobe_openat_x64",
		"kprobe_openat2_x64", "kretprobe_openat2_x64",
		"kprobe_open_x64", "kretprobe_open_x64",
		"kprobe_creat_ia32", "kretprobe_creat_ia32",
		"kprobe_execve_x64",
		"kprobe_write_x64", "kretprobe_write_x64",
		"kretprobe_noentry_x64",
	}
	for _, tc := range []struct {
		name     string
		attached []string
		want     []string
	}{
		{"all attached", progs, nil},
		// open(2) and the ia32 creat pair the same way.
		{"open return lost", []string{"kprobe_openat_x64", "kretprobe_openat_x64", "kprobe_open_x64",
			"kprobe_creat_ia32", "kretprobe_creat_ia32"}, []string{"kprobe_open_x64"}},
		{"ia32 creat return lost", []string{"kprobe_openat_x64", "kretprobe_openat_x64", "kprobe_open_x64",
			"kretprobe_open_x64", "kprobe_creat_ia32"}, []string{"kprobe_creat_ia32"}},
		{"openat return lost", []string{"kprobe_openat_x64", "kprobe_openat2_x64", "kretprobe_openat2_x64", "kprobe_execve_x64"},
			[]string{"kprobe_openat_x64"}},
		// openat2 absent on the kernel: neither half attached, nothing lost.
		{"pair absent", []string{"kprobe_openat_x64", "kretprobe_openat_x64", "kprobe_execve_x64"}, nil},
		{"write return lost", []string{"kprobe_openat_x64", "kretprobe_openat_x64", "kprobe_write_x64"},
			[]string{"kprobe_write_x64"}},
		// An entry with no return program in the build, and a return with no
		// entry, are not pairs.
		{"no partner in the build", []string{"kprobe_execve_x64", "kretprobe_noentry_x64"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := unpairedEntries(progs, func(p string) bool { return slices.Contains(tc.attached, p) })
			if !slices.Equal(got, tc.want) {
				t.Fatalf("unpairedEntries = %v, want %v", got, tc.want)
			}
		})
	}
}

// isOpenFamilySymbol decides which probes count as "open attached" and which
// unpaired entries Open refuses. It must take every open-family entry the
// tracer hooks, on every table, and nothing else.
func TestIsOpenFamilySymbol(t *testing.T) {
	for sym, want := range map[string]bool{
		"__x64_sys_open": true, "__x64_sys_openat": true, "__x64_sys_openat2": true, "__x64_sys_creat": true,
		"__arm64_sys_openat": true, "__arm64_sys_openat2": true,
		"__ia32_sys_open": true, "__ia32_sys_openat": true, "__ia32_sys_openat2": true, "__ia32_sys_creat": true,
		"__ia32_compat_sys_open": true, "__ia32_compat_sys_openat": true,
		// Not opens, though some share a prefix with one.
		"__x64_sys_open_by_handle_at": false, "__x64_sys_open_tree": false, "__x64_sys_openat2x": false,
		"__x64_sys_execve": false, "__x64_sys_close": false, "__x64_sys_write": false,
		"vm_mmap_pgoff": false, "security_socket_sendmsg": false, "openat": false, "": false,
		"__x32_compat_sys_open": false,
	} {
		if got := isOpenFamilySymbol(sym); got != want {
			t.Errorf("isOpenFamilySymbol(%q) = %v, want %v", sym, got, want)
		}
	}
}
