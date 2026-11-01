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

package ebpf

import (
	"strings"
	"testing"
)

// kprobeNamesFor returns two slices that are parallel by position: the program
// and the kernel symbol it attaches to. Adding a program to the first and not
// the second shifts every later pair, and attach is best-effort, so the
// symptom is a hook that is loaded and never fires (#15640: the link probes
// were added to the program list alone, and a link(2) was recorded by no one).

// programSyscall is the syscall a program named kprobe_<name>_<arch> or
// kretprobe_<name>_<arch> belongs to, or "" for a program that is not named
// after a syscall.
func programSyscall(prog, arch string) string {
	suffix := "_" + arch
	if !strings.HasSuffix(prog, suffix) {
		return ""
	}
	name := strings.TrimSuffix(prog, suffix)
	name = strings.TrimPrefix(strings.TrimPrefix(name, "kretprobe_"), "kprobe_")
	return name
}

// spelledDifferently lists the programs whose name is not the syscall's name,
// each with the symbol it is meant to attach to. A program that is not here
// must attach to __<arch>_sys_<its name>.
var spelledDifferently = map[string]string{
	"kprobe_pwrite_x64":      "__x64_sys_pwrite64",
	"kretprobe_pwrite_x64":   "__x64_sys_pwrite64",
	"kprobe_pwrite_arm64":    "__arm64_sys_pwrite64",
	"kretprobe_pwrite_arm64": "__arm64_sys_pwrite64",
	// The ia32 table's open and openat are compat entry points
	// (syscall_32.tbl: compat_sys_open, compat_sys_openat).
	"kprobe_open_ia32":      "__ia32_compat_sys_open",
	"kretprobe_open_ia32":   "__ia32_compat_sys_open",
	"kprobe_openat_ia32":    "__ia32_compat_sys_openat",
	"kretprobe_openat_ia32": "__ia32_compat_sys_openat",
}

func TestKprobeProgramsAttachToTheSyscallTheirNameSays(t *testing.T) {
	for _, tc := range []struct{ goarch, arch string }{{"amd64", "x64"}, {"arm64", "arm64"}} {
		t.Run(tc.goarch, func(t *testing.T) {
			progs, syms := kprobeNamesFor(tc.goarch)
			if len(progs) != len(syms) {
				t.Fatalf("%d programs but %d symbols: the lists are parallel", len(progs), len(syms))
			}
			for i, prog := range progs {
				arch := tc.arch
				name := programSyscall(prog, arch)
				if name == "" && tc.goarch == "amd64" {
					arch = "ia32"
					name = programSyscall(prog, arch)
				}
				if name == "" {
					continue
				}
				want := "__" + arch + "_sys_" + name
				if w, ok := spelledDifferently[prog]; ok {
					want = w
				}
				if syms[i] != want {
					t.Errorf("program %s (index %d) attaches to %q, want %q", prog, i, syms[i], want)
				}
			}
		})
	}
}

// The link probes specifically: the entry stashes the new name, the return
// emits the event, and arm64 has only linkat.
func TestTheLinkProbesAreInTheAttachLists(t *testing.T) {
	for goarch, want := range map[string][]string{
		"amd64": {"kprobe_linkat_x64", "kprobe_link_x64", "kretprobe_linkat_x64", "kretprobe_link_x64"},
		"arm64": {"kprobe_linkat_arm64", "kretprobe_linkat_arm64"},
	} {
		progs, _ := kprobeNamesFor(goarch)
		have := map[string]bool{}
		for _, p := range progs {
			have[p] = true
		}
		for _, w := range want {
			if !have[w] {
				t.Errorf("%s: %s is not in the attach list", goarch, w)
			}
		}
	}
}

// Every x64 file-mutation probe has an ia32 twin: a 32-bit build's unlink,
// rename, link and chmod reach only the ia32 table, and without its probes they
// were recorded by no one while the files dimension claimed complete
// (tracecheck exec-indirect, ia32 variant).
func TestEveryFileMutationProbeHasAnIA32Twin(t *testing.T) {
	progs, _ := kprobeNamesFor("amd64")
	have := map[string]bool{}
	for _, p := range progs {
		have[p] = true
	}
	for _, sys := range []string{"unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2", "link", "linkat",
		"chmod", "fchmodat", "fchmodat2"} {
		for _, kind := range []string{"kprobe", "kretprobe"} {
			if !have[kind+"_"+sys+"_x64"] {
				t.Errorf("%s_%s_x64 is not in the attach list", kind, sys)
			}
			if !have[kind+"_"+sys+"_ia32"] {
				t.Errorf("%s_%s_ia32 is not in the attach list: an ia32 %s is recorded by no one", kind, sys, sys)
			}
		}
	}
}

// The open-family probes are the ones Open counts as "opens attached", the
// ones whose unpaired entry it refuses, and the ones OpenHooksAttached names:
// isOpenFamilySymbol must take exactly the symbols those programs attach to.
func TestOpenFamilyProgramsAreTheOpenFamilySymbols(t *testing.T) {
	for _, goarch := range []string{"amd64", "arm64"} {
		progs, syms := kprobeNamesFor(goarch)
		n := 0
		for i, prog := range progs {
			name := strings.TrimPrefix(strings.TrimPrefix(prog, "kretprobe_"), "kprobe_")
			name = name[:strings.LastIndex(name, "_")]
			open := name == "open" || name == "openat" || name == "openat2" || name == "creat"
			if open {
				n++
			}
			if got := isOpenFamilySymbol(syms[i]); got != open {
				t.Errorf("%s: %s attaches to %s, isOpenFamilySymbol = %v, want %v", goarch, prog, syms[i], got, open)
			}
		}
		want := map[string]int{"amd64": 16, "arm64": 4}[goarch]
		if n != want {
			t.Errorf("%s: %d open-family programs in the attach list, want %d", goarch, n, want)
		}
	}
}
