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
		"kprobe_execve_x64",
		"kprobe_write_x64", "kretprobe_write_x64",
		"kretprobe_vfork_x64",
	}
	for _, tc := range []struct {
		name     string
		attached []string
		want     []string
	}{
		{"all attached", progs, nil},
		{"openat return lost", []string{"kprobe_openat_x64", "kprobe_openat2_x64", "kretprobe_openat2_x64", "kprobe_execve_x64"},
			[]string{"kprobe_openat_x64"}},
		// openat2 absent on the kernel: neither half attached, nothing lost.
		{"pair absent", []string{"kprobe_openat_x64", "kretprobe_openat_x64", "kprobe_execve_x64"}, nil},
		{"write return lost", []string{"kprobe_openat_x64", "kretprobe_openat_x64", "kprobe_write_x64"},
			[]string{"kprobe_write_x64"}},
		// An entry with no return program in the build, and a return with no
		// entry, are not pairs.
		{"no partner in the build", []string{"kprobe_execve_x64", "kretprobe_vfork_x64"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := unpairedEntries(progs, func(p string) bool { return slices.Contains(tc.attached, p) })
			if !slices.Equal(got, tc.want) {
				t.Fatalf("unpairedEntries = %v, want %v", got, tc.want)
			}
		})
	}
}
