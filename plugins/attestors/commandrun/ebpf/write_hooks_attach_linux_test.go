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
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// writeHookTable is the kernel-matrix table this test fills: one
// "kmx-table: <name>: a | b | c | d" stdout line per row, which `jade ci
// kernel-matrix report` renders into the job summary (kernelmatrix.Tables).
const writeHookTable = "write-hooks"

// writeHookRow is the verdict for one write channel on this kernel.
type writeHookRow struct {
	hook, target, status, detail string
	bad                          bool // a hook this kernel should have taken did not attach
}

// writeHookVerdict judges one fexit write hook from what the kernel's BTF
// says of its target (n args, or absent) and whether it attached. A target
// the kernel lacks is a fallback (the run judges files by name, visibly:
// ebpfWriteHooksMissing). A target present with the arity the program reads
// must attach. A target present with another arity is the program's fault,
// not the kernel's: the hook is pruned, and that is a finding too, except for
// a channel hook, whose target's signature differs by kernel (do_truncate
// takes 4 arguments before 5.12): pruned and named, like an absent one. A
// channel hook marked absentOK whose function the kernel lacks
// (backing_file_write_iter before 6.8) is not applicable: its writes go
// through another hook.
func writeHookVerdict(h writeHook, n int, inBTF, attached bool) writeHookRow {
	r := writeHookRow{hook: strings.Replace(h.prog, "_", "/", 1), target: h.target} // fexit_x -> fexit/x, fentry_x -> fentry/x
	switch {
	case attached:
		r.status, r.detail = "attached", fmt.Sprintf("%d args", n)
	case h.channel && h.absentOK && !inBTF:
		r.status, r.detail = "not-applicable", "no such function on this kernel: its writes go through another hook (ebpfWriteHooksNotInKernel)"
	case h.channel && (!inBTF || n != h.nargs):
		r.status, r.detail = "fallback", fmt.Sprintf("the kernel's %s (in BTF: %v, %d args) is not the %d-arg function the program reads: pruned, files changed only this way unbound (ebpfWriteHooksMissing)", h.target, inBTF, n, h.nargs)
	case !inBTF:
		r.status, r.detail = "fallback", "no BTF function on this kernel: pruned, files judged by name (ebpfWriteHooksMissing)"
	case n != h.nargs:
		r.status, r.detail, r.bad = "MISSING", fmt.Sprintf("the kernel's %s takes %d args, the program reads %d: pruned", h.target, n, h.nargs), true
	default:
		r.status, r.detail, r.bad = "MISSING", "in BTF with the right arity, but did not attach", true
	}
	return r
}

// kallsymsHasText reports whether path lists sym as a core-kernel function
// (a kprobe target).
func kallsymsHasText(t *testing.T, path, sym string) bool {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: a fixed procfs path
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		x := strings.Fields(s.Text())
		if len(x) == 3 && x[2] == sym && (x[1] == "t" || x[1] == "T") {
			return true
		}
	}
	// A cut-short read would report a MISSING probe as a fallback.
	if err := s.Err(); err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return false
}

func TestWriteHookVerdict(t *testing.T) {
	h := writeHook{"fexit_vfs_writev", "vfs_writev", 5, false, false}
	for _, c := range []struct {
		n               int
		inBTF, attached bool
		status          string
		bad             bool
	}{
		{5, true, true, "attached", false},
		{0, false, false, "fallback", false},
		{4, true, false, "MISSING", true},
		{5, true, false, "MISSING", true},
	} {
		r := writeHookVerdict(h, c.n, c.inBTF, c.attached)
		if r.status != c.status || r.bad != c.bad {
			t.Errorf("n=%d inBTF=%v attached=%v: got %s bad=%v, want %s bad=%v", c.n, c.inBTF, c.attached, r.status, r.bad, c.status, c.bad)
		}
	}
	// do_truncate at 5.10 and 5.11: 4 args, no user namespace yet: a channel
	// pruned and named, not the program's fault.
	ch := writeHook{"fexit_do_truncate", "do_truncate", 5, true, false}
	for _, c := range []struct {
		n               int
		inBTF, attached bool
		status          string
		bad             bool
	}{
		{5, true, true, "attached", false},
		{4, true, false, "fallback", false},
		{0, false, false, "fallback", false},
		{5, true, false, "MISSING", true},
	} {
		r := writeHookVerdict(ch, c.n, c.inBTF, c.attached)
		if r.status != c.status || r.bad != c.bad {
			t.Errorf("channel n=%d inBTF=%v attached=%v: got %s bad=%v, want %s bad=%v", c.n, c.inBTF, c.attached, r.status, r.bad, c.status, c.bad)
		}
	}
	// backing_file_write_iter before 6.8: absent, not applicable.
	bk := writeHook{"fexit_backing_file_write_iter", "backing_file_write_iter", 5, true, true}
	for _, c := range []struct {
		n               int
		inBTF, attached bool
		status          string
		bad             bool
	}{
		{5, true, true, "attached", false},
		{0, false, false, "not-applicable", false},
		{4, true, false, "fallback", false},
		{5, true, false, "MISSING", true},
	} {
		r := writeHookVerdict(bk, c.n, c.inBTF, c.attached)
		if r.status != c.status || r.bad != c.bad {
			t.Errorf("channel n=%d inBTF=%v attached=%v: got %s bad=%v, want %s bad=%v", c.n, c.inBTF, c.attached, r.status, r.bad, c.status, c.bad)
		}
	}
}

// TestWriteHooksAttachWhereTheKernelHasThem is #15741's probe-attach report:
// on a real kernel it loads the tracer, records which write channels attached
// and which fell back (and to what) as a kernel-matrix table, and fails when
// a hook this kernel should have taken did not attach.
func TestWriteHooksAttachWhereTheKernelHasThem(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer func() { _ = c.Close() }()

	attached := c.WroteHooksAttached()
	funcArgs := kernelFuncArgs()
	rows := make([]writeHookRow, 0, len(writeHooks)+1)
	for _, h := range writeHooks {
		n, inBTF := funcArgs(h.target)
		rows = append(rows, writeHookVerdict(h, n, inBTF, slices.Contains(attached, h.prog)))
	}

	// Shared writable mappings: vm_mmap_pgoff names the struct file mmap
	// maps; without it the sys_mmap entry probe reads the fd table, which a
	// sibling can rebind between the read and the mapping.
	viaVM := false
	if m, ok := c.coll.Maps["mmap_via_vm"]; ok {
		var v uint32
		viaVM = m.Lookup(uint32(1), &v) == nil && v == 1
	}
	mm := writeHookRow{hook: "kprobe/vm_mmap_pgoff", target: "vm_mmap_pgoff (shared writable mmap)"}
	switch {
	case viaVM:
		mm.status, mm.detail = "attached", "names the mapped struct file"
	case !kallsymsHasText(t, "/proc/kallsyms", "vm_mmap_pgoff"):
		mm.status, mm.detail = "fallback", "no vm_mmap_pgoff symbol: the sys_mmap entry probe names the file from the fd table"
	default:
		mm.status, mm.detail, mm.bad = "MISSING", "vm_mmap_pgoff is in kallsyms but the probe did not attach; fell back to the sys_mmap entry probe", true
	}
	rows = append(rows, mm)

	fmt.Printf("kmx-table: %s: hook | target | status | detail\n", writeHookTable)
	for _, r := range rows {
		fmt.Printf("kmx-table: %s: %s | %s | %s | %s\n", writeHookTable, r.hook, r.target, r.status, r.detail)
	}
	for _, r := range rows {
		if r.bad {
			t.Errorf("%s: %s", r.hook, r.detail)
		}
	}
}
