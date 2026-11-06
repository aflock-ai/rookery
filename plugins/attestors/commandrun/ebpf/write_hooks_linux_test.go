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
	"slices"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// The write set is the six byte-counting paths (fallocate among them, which
// reports its length) plus five channel programs: truncation, with the
// fentry on notify_change its fexit needs to tell a call that moved the size
// from one that left it as it was (O_TRUNC, truncate and ftruncate all reach
// do_truncate); reflink; and two that name the real file under a stacked
// filesystem (overlayfs writes its upper file through vfs_iter_write to 6.6
// and backing_file_write_iter from 6.8). Only the six are required for files
// to decide; a missing channel is named, not fatal.
func TestWriteHookProgramsListsEveryChannel(t *testing.T) {
	want := []string{
		"fexit_vfs_write", "fexit_vfs_writev", "fexit_vfs_copy_file_range", "fexit_do_splice_direct", "fexit_do_splice",
		"fexit_vfs_fallocate", "fexit_do_truncate", "fentry_notify_change", "fexit_vfs_clone_file_range",
		"fexit_vfs_iter_write", "fexit_backing_file_write_iter",
	}
	if got := WriteHookPrograms(); !slices.Equal(got, want) {
		t.Fatalf("WriteHookPrograms() = %v, want %v", got, want)
	}
	if got := RequiredWriteHookPrograms(); !slices.Equal(got, want[:6]) {
		t.Fatalf("RequiredWriteHookPrograms() = %v, want %v", got, want[:6])
	}
}

// A kernel before 6.8 has no backing_file_write_iter: that program alone is
// pruned, and it is not applicable there (overlayfs writes through
// vfs_iter_write), never missing. A kernel without vfs_iter_write (exported
// at every tag, so absent only through a fault) has it pruned and missing.
func TestPruneWriteHooksNamesOnlyAbsentOKHooksNotInKernel(t *testing.T) {
	for _, c := range []struct {
		absent      string
		notInKernel []string
	}{
		{"backing_file_write_iter", []string{"fexit_backing_file_write_iter"}},
		{"vfs_iter_write", nil},
		{"do_truncate", nil},
		{"vfs_write", nil},
	} {
		spec := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{}}
		for _, name := range WriteHookPrograms() {
			spec.Programs[name] = &cebpf.ProgramSpec{Name: name}
		}
		got := pruneWriteHooks(spec, func(name string) (int, bool) {
			if name == c.absent {
				return 0, false
			}
			for _, h := range writeHooks {
				if h.target == name {
					return h.nargs, true
				}
			}
			return 0, false
		})
		if !slices.Equal(got, c.notInKernel) {
			t.Errorf("without %s: not in kernel = %v, want %v", c.absent, got, c.notInKernel)
		}
		// Every program on the absent target goes, and only those.
		for _, h := range writeHooks {
			if _, kept := spec.Programs[h.prog]; kept != (h.target != c.absent) {
				t.Errorf("without %s: %s kept = %v", c.absent, h.prog, kept)
			}
		}
	}
	// Present with another arity: pruned, not excused.
	spec := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{"fexit_backing_file_write_iter": {}}}
	if got := pruneWriteHooks(spec, func(string) (int, bool) { return 4, true }); got != nil {
		t.Errorf("an arity mismatch was excused: %v", got)
	}
}

// Only backing_file_write_iter may be absent without a loss.
func TestOnlyTheBackingFileHookIsAbsentOK(t *testing.T) {
	for _, h := range writeHooks {
		if h.absentOK != (h.prog == "fexit_backing_file_write_iter") {
			t.Errorf("%s absentOK = %v", h.prog, h.absentOK)
		}
	}
}
