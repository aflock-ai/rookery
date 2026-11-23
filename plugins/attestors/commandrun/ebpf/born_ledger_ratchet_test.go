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
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The writer state crosses the ring buffer as a bare byte (openat_event.pad
// bits 8-15), so a renumbered WST_* in the C source would turn one verdict
// into another with nothing failing to compile. This ratchet reads the
// source and holds each define equal to its Go constant, the shift to 8, and
// the facts the ledger cannot check at load: FMODE_CREATED is a #define, in
// no kernel's BTF.
func TestBornLedgerConstantsMatchBPFSource(t *testing.T) {
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	define := func(name string) (uint64, bool) {
		re := regexp.MustCompile(`(?m)^#define\s+` + name + `\s+(0x[0-9A-Fa-f]+|0[0-7]*|[1-9][0-9]*)\b`)
		m := re.FindSubmatch(src)
		if m == nil {
			return 0, false
		}
		v, err := strconv.ParseUint(string(m[1]), 0, 64)
		if err != nil {
			t.Fatalf("%s: parse %q: %v", name, m[1], err)
		}
		return v, true
	}

	want := map[string]uint8{
		"WST_NONE":            WriterStateNone,
		"WST_ABSENT":          WriterStateAbsent,
		"WST_CREATED_NOW":     WriterStateCreatedNow,
		"WST_CLEAN_AT_OPEN":   WriterStateCleanAtOpen,
		"WST_TAINTED_AT_OPEN": WriterStateTaintedAtOpen,
		"WST_UNSUPPORTED_FS":  WriterStateUnsupportedFS,
		"WST_MULTI":           WriterStateMulti,
		"WST_NONREGULAR":      WriterStateNonRegular,
		"WST_LEDGER_FULL":     WriterStateLedgerFull,
	}
	for name, goVal := range want {
		v, ok := define(name)
		if !ok {
			t.Errorf("#define %s not found in bpf/openat_kprobe.bpf.c", name)
			continue
		}
		if v != uint64(goVal) {
			t.Errorf("%s = %d in C, %d in Go", name, v, goVal)
		}
	}
	// Every WST_ code the source defines has a Go constant.
	for _, m := range regexp.MustCompile(`(?m)^#define\s+(WST_[A-Z_]+)\s`).FindAllSubmatch(src, -1) {
		n := string(m[1])
		if n == "WST_SHIFT" || n == "WST_MASK" {
			continue
		}
		if _, ok := want[n]; !ok {
			t.Errorf("%s is defined in C with no WriterState constant in Go", n)
		}
	}

	fixed := map[string]uint64{
		"WST_SHIFT":            8,
		"WST_MASK":             0xff00,
		"CILOCK_FMODE_CREATED": 0x100000, // v5.10, v6.6 fs.h; 1 << 20 at v7.3
		"CILOCK_O_TMPFILE":     020000000,
		"CILOCK_O_TRUNC":       01000,
		"CILOCK_FMODE_WRITE":   0x2,
		"BORN_KEY_NOGEN":       bornKeyNoGen,
	}
	for name, w := range fixed {
		v, ok := define(name)
		if !ok {
			t.Errorf("#define %s not found in bpf/openat_kprobe.bpf.c", name)
			continue
		}
		if v != w {
			t.Errorf("%s = %#x, want %#x", name, v, w)
		}
	}

	// Hooks the userspace mode check requires attached, each by the program
	// name bornTaintHooks loads it under.
	for _, sec := range []string{
		`SEC("fentry/security_file_receive")` + "\nint BPF_PROG(fentry_security_file_receive,",
		`SEC("fentry/security_path_truncate")` + "\nint BPF_PROG(fentry_security_path_truncate,",
		`SEC("fexit/drop_nlink")` + "\nint BPF_PROG(fexit_drop_nlink,",
		`SEC("fexit/clear_nlink")` + "\nint BPF_PROG(fexit_clear_nlink,",
		`SEC("fexit/set_nlink")` + "\nint BPF_PROG(fexit_set_nlink,",
	} {
		if !regexp.MustCompile(regexp.QuoteMeta(sec)).Match(src) {
			t.Errorf("BPF source lacks %q", sec)
		}
	}
	// The emit path must keep the writer state byte and the key bit, not
	// zero all of pad.
	if !regexp.MustCompile(`ev->pad &= 0x1ff00;`).Match(src) {
		t.Error("emit_openat_ret no longer keeps pad bits 8-16 (ev->pad &= 0x1ff00)")
	}
	// The ledger hook runs from security_file_open for every task: in
	// sfo_core, which has no watched-task filter, and which both the fentry
	// and its kprobe twin run.
	core := regexp.MustCompile(`(?s)\nsfo_core\(struct file \*file\)\n{.*?\n}\n`).Find(src)
	if core == nil {
		t.Fatal("sfo_core not found")
	}
	// The second argument is where the open's state goes: the stash entry's
	// pad or the open_inflight window's born word (born_pad).
	if !regexp.MustCompile(`born_on_open\(file, [a-z_]+\);`).Match(core) {
		t.Error("sfo_core must call born_on_open")
	}
	if regexp.MustCompile(`task_is_watched\(`).Match(core) {
		t.Error("sfo_core must not filter on the watched task: an outside writer is unwatched")
	}
	for _, prog := range []string{`int BPF_PROG\(fentry_security_file_open,`, `int BPF_KPROBE\(kprobe_security_file_open,`} {
		body := regexp.MustCompile(`(?s)` + prog + `.*?\n}\n`).Find(src)
		if body == nil || !regexp.MustCompile(`sfo_core\(file\)`).Match(body) {
			t.Errorf("%s must run sfo_core", prog)
		}
	}
}

// Every walking program has a kname scratch slot of its own: a trampoline
// program preempted halfway through a walk keeps its scratch, and another
// program walking on that CPU would otherwise overwrite it and have the
// first record the second's name.
func TestKnameWalkersHaveTheirOwnScratch(t *testing.T) {
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	slots := map[string]string{}
	for _, m := range regexp.MustCompile(`#define (KNAME_SLOT_[A-Z]+)\s+(\d+)`).FindAllSubmatch(src, -1) {
		if prev, dup := slots[string(m[2])]; dup {
			t.Errorf("%s and %s share scratch slot %s", prev, m[1], m[2])
		}
		slots[string(m[2])] = string(m[1])
	}
	if len(slots) < 6 {
		t.Errorf("%d kname slots, want one per walking program (6)", len(slots))
	}
	if regexp.MustCompile(`kname_snap\(\s*0\s*\)|kname_snap\(\)`).Match(src) {
		t.Error("a walk takes slot 0 by number, not its program's slot")
	}
	for _, prog := range []string{"fentry_security_path_unlink", "fentry_security_path_rmdir"} {
		body := regexp.MustCompile(`(?s)BPF_PROG\(` + prog + `,.*?\n}\n`).Find(src)
		if body == nil || !regexp.MustCompile(`KNAME_SLOT_`).Match(body) {
			t.Errorf("%s shares path_unlink_hook and must pass its own slot", prog)
		}
	}
}

// The touch hooks (born_on_touch) note every task that is about to take write
// access before it takes it, so a raced birth can name its holders. They are
// optional to the ledger's mode, and every race verdict depends on them, so the
// tables that attach them and the C programs they name must stay one set.
func TestTouchHooksAreWiredAsOptionalHooksWithKprobeTwins(t *testing.T) {
	src, err := os.ReadFile("bpf/openat_kprobe.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range bornTouchHooks {
		for _, o := range bornHookOrder {
			if o == h {
				t.Errorf("%s is in bornHookOrder: a kernel without it would switch the whole ledger off", h)
			}
		}
		var th *bornTaintHook
		for i := range bornTaintHooks {
			if bornTaintHooks[i].hook == h {
				th = &bornTaintHooks[i]
			}
		}
		if th == nil {
			t.Errorf("%s is not in bornTaintHooks: nothing attaches it", h)
			continue
		}
		if !th.atLeast {
			t.Errorf("%s must accept a kernel signature with more arguments (do_dentry_open's list changed in 6.8)", h)
		}
		tw, ok := bornKprobeTwins[h]
		if !ok || tw.target != th.target {
			t.Errorf("%s has no kprobe twin on %s: a preemptible kernel would attach the fentry, whose skipped runs void every verdict", h, th.target)
			continue
		}
		for _, sec := range []string{
			`SEC("fentry/` + th.target + `")` + "\nint BPF_PROG(" + th.prog + ",",
			`SEC("kprobe/` + th.target + `")` + "\nint BPF_KPROBE(" + tw.prog + ",",
		} {
			if !regexp.MustCompile(regexp.QuoteMeta(sec)).Match(src) {
				t.Errorf("BPF source lacks %q", sec)
			}
		}
	}
	// Both entry points reach the one body, and only a write open takes the
	// count: a toucher is noted before it is counted.
	for _, want := range []string{
		`born_on_dentry_open(file);`,
		`born_on_vfs_truncate(path);`,
		`if (!(fmode & CILOCK_FMODE_WRITE) && !(fflags & CILOCK_O_TRUNC)) return;`,
		`born_note_racer(inode, k, st, 1);`,
		`born_on_stacked_touch(inode);`,
		`#define CILOCK_OVERLAYFS_MAGIC 0x794c7630`,
		`born_note_racer(inode, &k, st, !lineage);`,
		`if (lineage && creating) return;`,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("BPF source lacks %q", want)
		}
	}
	// Only the birth spends a note: a death (or anything else) that deleted one
	// would let a toucher's bit vanish between its lookup and its store, and
	// the reused-number flag the death-time deletion needed is gone.
	if n := strings.Count(string(src), "bpf_map_delete_elem(&pre_open"); n != 1 {
		t.Errorf("BPF source deletes from pre_open in %d places, want only the birth's spend", n)
	}
	// A race byte is only ever stored 1 by a plain store; an OR (a read, then a
	// write of the old value) would write over a concurrent store of 1.
	if regexp.MustCompile(`->(died|post_out|post_lin|pre_out|pre_lin|raced)\s*(\|=|=\s*0\b)`).Match(src) {
		t.Error("BPF source writes a race byte other than as a plain store of 1")
	}
	if strings.Contains(string(src), "->reused") {
		t.Error("BPF source still sets the reused flag: the key's death is v->died")
	}
	// The verdict reads no clock, and no grace is left in the object.
	for _, gone := range []string{"born_ns", "raceGrace"} {
		if strings.Contains(string(src), gone) {
			t.Errorf("BPF source still mentions %s", gone)
		}
	}
}
