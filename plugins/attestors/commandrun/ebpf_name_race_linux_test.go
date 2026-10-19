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
// 733 of 1500 racing unlinks recorded the wrong name). Since #13623 the
// kernel names the object itself, inside fentry/security_path_*, and only
// that name is recorded. The unit tests below drive recordEBPFFileOp; the e2e
// races against a real tracee are in ebpf_name_race_mq_linux_test.go and
// ebpf_kname_swap_linux_test.go.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// dirIdent is dir's identity as the kernel's s_dev and i_ino encode it.
func dirIdent(t *testing.T, dir string) (uint32, uint64) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	dev := uint64(st.Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
	return uint32(unix.Major(dev)<<20 | unix.Minor(dev)), st.Ino
}

func newEBPFPctx() *ptraceContext {
	return &ptraceContext{processes: map[int]*ProcessInfo{}, threadGroup: map[int]int{}}
}

func TestRecordEBPFFileOpRecordsTheNameTheKernelWalked(t *testing.T) {
	p := newEBPFPctx()
	for _, ev := range []ebpf.FileOpEvent{
		{Op: ebpf.EVT_RENAMEAT, Path: "/w/a", Path2: "/w/b", KName: ebpf.KNamePath | ebpf.KNamePath2},
		{Op: ebpf.EVT_UNLINKAT, Path: "/w/c", KName: ebpf.KNamePath},
		{Op: ebpf.EVT_FCHMODAT, Path: "/w/d", Mode: 0o755, KName: ebpf.KNamePath},
	} {
		ev.PID, ev.TGID = 7, 7
		recordEBPFFileOp(p, &ev)
	}
	fo := p.processes[7].FileOps
	if fo == nil || len(fo.Renames) != 1 || fo.Renames[0].OldPath != "/w/a" || fo.Renames[0].NewPath != "/w/b" ||
		len(fo.Deletes) != 1 || fo.Deletes[0].Path != "/w/c" || len(fo.PermChanges) != 1 || fo.PermChanges[0].Path != "/w/d" {
		t.Fatalf("file ops %+v, want the kernel's names", fo)
	}
	if p.ebpfNamesUnverified != 0 {
		t.Fatalf("unverified = %d for names the kernel walked", p.ebpfNamesUnverified)
	}
}

func TestRecordEBPFFileOpRefusedCallRecordsNothing(t *testing.T) {
	p := newEBPFPctx()
	recordEBPFFileOp(p, &ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: ebpf.EVT_UNLINKAT, Path: "/nope", Ret: -2, KName: ebpf.KNamePath})
	if rec, ok := p.processes[7]; ok && rec.FileOps != nil && len(rec.FileOps.Deletes) != 0 {
		t.Fatalf("a refused unlink was recorded: %+v", rec.FileOps)
	}
}

// Every op, and every way a name can lack the kernel's (no hook, a walk
// that did not finish, a rename with only one side walked), with a kernel
// identity that a stat of the user string would confirm: nothing is recorded
// from the user string, and each one is counted. A later stat is what a
// directory swap defeats (#13623), so it is never a fallback.
func TestRecordEBPFFileOpWithoutTheKernelsNameIsCountedAndNotRecorded(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dev, ino := dirIdent(t, dir)
	ident := ebpf.PathIdent{OldDirDev: dev, OldDirIno: ino, OldName: "a", NewDirDev: dev, NewDirIno: ino, NewName: "b"}
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	evs := make([]ebpf.FileOpEvent, 0, 10) // (unlink, chmod: 1 kname; rename: 3) x 2 identities
	for _, op := range []uint32{ebpf.EVT_UNLINKAT, ebpf.EVT_FCHMODAT, ebpf.EVT_RENAMEAT} {
		knames := []uint32{0}
		if op == ebpf.EVT_RENAMEAT {
			knames = []uint32{0, ebpf.KNamePath, ebpf.KNamePath2}
		}
		for _, k := range knames {
			for _, identOK := range []bool{false, true} {
				evs = append(evs, ebpf.FileOpEvent{EventHeader: ebpf.EventHeader{PID: 7, TGID: 7}, Op: op,
					Path: a, Path2: b, Mode: 0o700, KName: k, IdentOK: identOK, Ident: ident})
			}
		}
	}
	p := newEBPFPctx()
	for i := range evs {
		recordEBPFFileOp(p, &evs[i])
	}
	if rec, ok := p.processes[7]; ok && rec.FileOps != nil &&
		len(rec.FileOps.Deletes)+len(rec.FileOps.Renames)+len(rec.FileOps.PermChanges) != 0 {
		t.Fatalf("a mutation the kernel did not name was recorded: %+v", rec.FileOps)
	}
	if p.ebpfNamesUnverified != uint64(len(evs)) {
		t.Fatalf("unverified = %d, want %d", p.ebpfNamesUnverified, len(evs))
	}
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF,
		Diagnostics: TraceDiagnostics{EBPFNamesUnverified: p.ebpfNamesUnverified}})
	race, unproven := false, false
	for _, g := range cov.Gaps {
		race = race || g.Kind == GapPathNameRace
		unproven = unproven || (g.Kind == GapPathNameUnproven && g.Count == uint64(len(evs)))
	}
	if race || !unproven || cov.Complete {
		t.Errorf("coverage %+v: want path-name-unproven counting %d, no path-name-race, not complete", cov, len(evs))
	}
}
