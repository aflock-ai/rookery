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

// #13423 on the eBPF backend. The kprobe read a rename's or unlink's path out
// of the tracee's memory at syscall entry; the kernel read it again, and a
// sibling thread could rewrite it in between (763 of 1500 racing renames and
// 733 of 1500 racing unlinks recorded the wrong name). The record now takes
// the kernel's own identity from fentry/security_path_* and keeps a name only
// when it agrees. The unit tests below drive recordEBPFFileOp with events of
// both kinds; the e2e races against a real tracee are in
// ebpf_name_race_mq_linux_test.go.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

func identOf(t *testing.T, dir string) (uint32, uint64) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	// The kernel's s_dev is MKDEV-encoded (major<<20 | minor), not glibc's st_dev.
	dev := uint64(st.Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
	return unix.Major(dev)<<20 | unix.Minor(dev), st.Ino
}

func newEBPFPctx() *ptraceContext {
	return &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
}

func TestRecordEBPFFileOpKeepsANameTheKernelIdentityConfirms(t *testing.T) {
	dir := t.TempDir()
	dev, ino := identOf(t, dir)
	p := newEBPFPctx()
	ev := &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_RENAMEAT,
		Path: filepath.Join(dir, "a"), Path2: filepath.Join(dir, "b"), IdentOK: true,
		Ident: ebpf.PathIdent{Kind: ebpf.PathOpRename, OldDirDev: dev, OldDirIno: ino, NewDirDev: dev, NewDirIno: ino, OldName: "a", NewName: "b"}}
	recordEBPFFileOp(p, ev)
	fo := p.processes[7].FileOps
	if fo == nil || len(fo.Renames) != 1 || fo.Renames[0].NewPath != filepath.Join(dir, "b") {
		t.Fatalf("rename not recorded: %+v", fo)
	}
	if p.ebpfNamesMismatched != 0 || p.ebpfNamesUnverified != 0 {
		t.Fatalf("races=%d unverified=%d for an agreeing event", p.ebpfNamesMismatched, p.ebpfNamesUnverified)
	}
	// Review round 3 on #13510: the agreement was checked by a stat after the
	// call, which a directory swap can defeat, so the kept name is declared.
	if p.ebpfNamesCheckedLate != 1 {
		t.Fatalf("checkedLate = %d, want 1: a kept name checked after the fact is counted", p.ebpfNamesCheckedLate)
	}
}

func TestRecordEBPFFileOpDropsANameTheKernelContradicts(t *testing.T) {
	dir := t.TempDir()
	dev, ino := identOf(t, dir)
	for _, c := range []struct {
		name string
		ev   ebpf.FileOpEvent
	}{
		{"other component", ebpf.FileOpEvent{Op: ebpf.EVT_UNLINKAT, Path: filepath.Join(dir, "a"), IdentOK: true,
			Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "b"}}},
		{"other directory", ebpf.FileOpEvent{Op: ebpf.EVT_UNLINKAT, Path: filepath.Join(dir, "a"), IdentOK: true,
			Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino + 1, OldName: "a"}}},
		{"rename destination", ebpf.FileOpEvent{Op: ebpf.EVT_RENAMEAT, Path: filepath.Join(dir, "a"), Path2: filepath.Join(dir, "b"), IdentOK: true,
			Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "a", NewDirDev: dev, NewDirIno: ino, NewName: "c"}}},
	} {
		p := newEBPFPctx()
		c.ev.PID, c.ev.TGID = 7, 7
		recordEBPFFileOp(p, &c.ev)
		if fo := p.processes[7].FileOps; fo != nil && (len(fo.Deletes)+len(fo.Renames)) != 0 {
			t.Errorf("%s: recorded under a name the kernel did not act on: %+v", c.name, fo)
		}
		if p.ebpfNamesMismatched != 1 {
			t.Errorf("%s: mismatched = %d, want 1", c.name, p.ebpfNamesMismatched)
		}
		if ev := p.processes[7].SyscallEvents; len(ev) != 1 {
			t.Errorf("%s: %d events, want the mismatch named once", c.name, len(ev))
		}
	}
}

func TestRecordEBPFFileOpRefusedCallRecordsNothing(t *testing.T) {
	p := newEBPFPctx()
	recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT, Path: "/nope", Ret: -2})
	if rec, ok := p.processes[7]; ok && rec.FileOps != nil && len(rec.FileOps.Deletes) != 0 {
		t.Fatalf("a refused unlink was recorded: %+v", rec.FileOps)
	}
}

// Review of #13510: a mutation with no kernel identity (the hook did not
// attach, or its stash was full) is exactly the unchecked user string the
// race exploits. It is counted, so coverage says so, and not recorded.
func TestRecordEBPFFileOpWithoutIdentityIsCountedAndNotRecorded(t *testing.T) {
	p := newEBPFPctx()
	for _, ev := range []ebpf.FileOpEvent{
		{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT, Path: "/tmp/x"},
		{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_RENAMEAT, Path: "/tmp/x", Path2: "/tmp/y"},
		{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_FCHMODAT, Path: "/tmp/x", Mode: 0o755},
	} {
		recordEBPFFileOp(p, &ev)
	}
	if rec, ok := p.processes[7]; ok && rec.FileOps != nil &&
		len(rec.FileOps.Deletes)+len(rec.FileOps.Renames)+len(rec.FileOps.PermChanges) != 0 {
		t.Fatalf("an unidentified mutation was recorded from the user string: %+v", rec.FileOps)
	}
	if p.ebpfNamesUnverified != 3 {
		t.Fatalf("unverified = %d, want 3", p.ebpfNamesUnverified)
	}
}

// Review round 4 on #13510: a parent that cannot be stat'ed when the event is
// consumed (removed after an ordinary unlink) is no evidence of a rewrite.
// It is counted unverified and not recorded, never reported as a race.
func TestRecordEBPFFileOpWithAGoneParentIsUnverifiedNotARace(t *testing.T) {
	p := newEBPFPctx()
	gone := filepath.Join(t.TempDir(), "removed-dir", "f")
	recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT,
		Path: gone, IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: 1, OldDirIno: 2, OldName: "f"}})
	if p.ebpfNamesMismatched != 0 {
		t.Errorf("a gone parent was reported as %d name race(s)", p.ebpfNamesMismatched)
	}
	if p.ebpfNamesUnverified != 1 {
		t.Errorf("unverified = %d, want 1", p.ebpfNamesUnverified)
	}
	if rec, ok := p.processes[7]; ok && rec.FileOps != nil && len(rec.FileOps.Deletes) != 0 {
		t.Errorf("recorded with an unchecked parent: %+v", rec.FileOps.Deletes)
	}
}

// Review round 5 on #13510: a path that stayed relative (the process left
// before its cwd was read, and the identity search found nothing) was
// counted as a name race. Nothing contradicted the kernel; it is unverified.
func TestRecordEBPFFileOpWithAnUnplacedPathIsUnverifiedNotARace(t *testing.T) {
	p := newEBPFPctx()
	recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT,
		Path: "still/relative", IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: 1, OldDirIno: 2, OldName: "relative"}})
	if p.ebpfNamesMismatched != 0 || p.ebpfNamesUnverified != 1 {
		t.Errorf("races=%d unverified=%d, want 0 and 1", p.ebpfNamesMismatched, p.ebpfNamesUnverified)
	}
}

// Review round 6 on #13510: chmod follows a last symlink, and
// security_path_chmod reports the target's dentry, so chmod("link") with
// link -> real was compared as "link" against "real" and reported as a
// race. It is recorded under the target the kernel changed.
func TestRecordEBPFChmodThroughASymlinkIsTheTargetNotARace(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	dev, ino := identOf(t, dir)
	p := newEBPFPctx()
	recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_FCHMODAT,
		Path: filepath.Join(dir, "link"), Mode: 0o600, IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "real"}})
	if p.ebpfNamesMismatched != 0 {
		t.Fatalf("a chmod through a symlink was reported as %d race(s)", p.ebpfNamesMismatched)
	}
	fo := p.processes[7].FileOps
	if fo == nil || len(fo.PermChanges) != 1 || fo.PermChanges[0].Path != real {
		t.Fatalf("permChanges = %+v, want one on %s", fo, real)
	}
}

// Review round 10 on #13510: the identity check stats the parent after the
// call, so an ordinary unlink of d/f, a rename of d to old and a mkdir of a
// new d, all before the event is consumed, mismatch exactly as a rewritten
// name would. A mismatch is therefore unproven: not recorded, counted in
// path-name-unproven, and never a name race, until #13623 binds the name in
// the kernel.
func TestEBPFMismatchAfterTheParentWasReplacedIsUnprovenNotARace(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(root, "d")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dev, ino := identOf(t, d) // the directory the kernel unlinked in
	if err := os.Remove(filepath.Join(d, "f")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(d, filepath.Join(root, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := newEBPFPctx()
	recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT,
		Path: filepath.Join(d, "f"), IdentOK: true, Ident: ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "f"}})
	if p.ebpfNamesMismatched != 1 {
		t.Fatalf("mismatched = %d, want 1", p.ebpfNamesMismatched)
	}
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF,
		Diagnostics: TraceDiagnostics{EBPFNamesMismatched: p.ebpfNamesMismatched}})
	race, unproven := false, false
	for _, g := range cov.Gaps {
		race = race || g.Kind == GapPathNameRace
		unproven = unproven || (g.Kind == GapPathNameUnproven && g.Count == 1)
	}
	if race || !unproven {
		t.Errorf("gaps %+v: want path-name-unproven counting 1 and no path-name-race", cov.Gaps)
	}
}
