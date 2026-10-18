// jade:ring merge-queue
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

// #13423 on the eBPF backend, against the real tracer: a sibling thread
// rewrites a rename's, unlink's or open's path while the call runs. These need
// eBPF (skipped without), take seconds and depend on timing, so they run in
// the merge-queue ring; the deterministic unit tests of recordEBPFFileOp stay
// in ebpf_name_race_linux_test.go (review of #13510).

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// ---- e2e: the races against the real tracer (need eBPF; skip without) ------

func ebpfRace(t *testing.T, envVar, dir string) *CommandRun {
	t.Helper()
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(EnvVarFanotify, "off")
	t.Setenv("GORACE", "exitcode=0 halt_on_error=0")
	t.Setenv(envVar, dir)
	self, _ := os.Executable()
	rc, err := runAutoTraced(t, dir, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != traceModeEBPF.String() {
		t.Fatalf("backend %q", rc.resolvedTraceBackend)
	}
	return rc
}

func ebpfRenameRace(t *testing.T) (wrong, recorded int, races uint64, rc *CommandRun) {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < pnrN; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("src_%04d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rc = ebpfRace(t, pnrRenameEnv, dir)
	real, _ := filepath.EvalSymlinks(dir)
	got := map[string]string{}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, r := range fo.Renames {
				got[r.OldPath] = r.NewPath
			}
		}
	}
	for i := 0; i < pnrN; i++ {
		var onDisk string
		for _, s := range []string{"A", "B"} {
			p := filepath.Join(real, fmt.Sprintf("dst_%04d_%s", i, s))
			if _, err := os.Stat(p); err == nil {
				onDisk = p
			}
		}
		if dst, ok := got[filepath.Join(real, fmt.Sprintf("src_%04d", i))]; ok {
			recorded++
			if dst != onDisk {
				wrong++
			}
		}
	}
	return wrong, recorded, rc.Summary.Diagnostics.EBPFNamesMismatched, rc
}

func TestEBPFRenameIsRecordedToTheDestinationTheKernelUsedOrFlagged(t *testing.T) {
	wrong, recorded, races, rc := ebpfRenameRace(t)
	if wrong != 0 {
		t.Fatalf("%d racing renames recorded to a destination the kernel did not use", wrong)
	}
	if recorded+int(races) < pnrN {
		t.Fatalf("%d recorded and %d flagged for %d renames: %d vanished", recorded, races, pnrN, pnrN-recorded-int(races))
	}
	t.Logf("%d renames recorded to the kernel's destination, %d flagged as races, of %d", recorded, races, pnrN)
	ebpfRaceReported(t, rc, races)
}

// ebpfRaceReported checks that the kernel identity was there for every
// mutation (the fentry hooks attached), that an attempted race reached
// summary.coverage, and that such a trace does not read as Complete.
func ebpfRaceReported(t *testing.T, rc *CommandRun, races uint64) {
	t.Helper()
	if u := rc.Summary.Diagnostics.EBPFNamesUnverified; u != 0 {
		t.Fatalf("%d mutations had no kernel identity: the fentry/security_path_* hooks did not attach", u)
	}
	// About half the tracee's calls do not race; a check that flags every one
	// of them never matches (the first cut compared the kernel's MKDEV s_dev
	// to glibc's st_dev and did exactly that).
	if races >= uint64(pnrN) {
		t.Fatalf("all %d mutations flagged as races: the identity check never matches", races)
	}
	if races == 0 {
		return
	}
	// A mismatch is unproven, never a race verdict, until #13623 binds the
	// name in the kernel (review round 10 on #13510).
	if g, ok := pnrCoverageHas(rc, GapPathNameUnproven); !ok || g.Count < races {
		t.Fatalf("%d mismatches counted but the %q gap says %+v (present %v)", races, GapPathNameUnproven, g, ok)
	}
	if g, ok := pnrCoverageHas(rc, GapPathNameRace); ok {
		t.Fatalf("an eBPF trace claimed a name race (%+v); a mismatch checked after the call cannot prove one", g)
	}
	if rc.Summary.Coverage.Complete {
		t.Error("a trace in which a name race was attempted must not read as complete")
	}
}

func TestEBPFRenameRaceControlWithoutVerificationLosesIt(t *testing.T) {
	prev := ebpfVerifyNames
	ebpfVerifyNames = false
	t.Cleanup(func() { ebpfVerifyNames = prev })
	wrong, _, _, _ := ebpfRenameRace(t)
	if wrong == 0 {
		t.Fatalf("0 of %d racing renames mis-recorded with verification off: this test cannot fail", pnrN)
	}
	t.Logf("control: %d of %d mis-recorded with verification off", wrong, pnrN)
}

func ebpfUnlinkRace(t *testing.T) (wrong, recorded int, races uint64, rc *CommandRun) {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < pnrN; i++ {
		for _, s := range []string{"A", "B"} {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("u%04d_%s", i, s)), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rc = ebpfRace(t, pnrUnlinkEnv, dir)
	real, _ := filepath.EvalSymlinks(dir)
	deleted := map[string]bool{}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, d := range fo.Deletes {
				deleted[d.Path] = true
			}
		}
	}
	for i := 0; i < pnrN; i++ {
		for _, s := range []string{"A", "B"} {
			p := filepath.Join(real, fmt.Sprintf("u%04d_%s", i, s))
			if deleted[p] {
				recorded++
				if _, err := os.Stat(p); err == nil {
					wrong++
				}
			}
		}
	}
	return wrong, recorded, rc.Summary.Diagnostics.EBPFNamesMismatched, rc
}

func TestEBPFUnlinkIsRecordedForTheFileTheKernelRemovedOrFlagged(t *testing.T) {
	wrong, recorded, races, rc := ebpfUnlinkRace(t)
	if wrong != 0 {
		t.Fatalf("%d deletes recorded for files still there", wrong)
	}
	if recorded+int(races) < pnrN {
		t.Fatalf("%d recorded and %d flagged for %d unlinks: %d vanished", recorded, races, pnrN, pnrN-recorded-int(races))
	}
	t.Logf("%d unlinks recorded for the file the kernel removed, %d flagged as races, of %d", recorded, races, pnrN)
	ebpfRaceReported(t, rc, races)
}

// Opens under eBPF are named from the kernel's own path (bpf_d_path on the
// struct file at security_file_open), never from the tracee's string, so the
// open race has nothing to switch off: this is the regression guard that it
// stays that way. The same race against ptrace (pnrOpenRace) is the control
// that the tracee does race.
func TestEBPFOpenNamesTheFileTheKernelOpened(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < pnrN; i++ {
		for _, s := range []string{"A", "B"} {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("p%04d_%s", i, s)), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rc := ebpfRace(t, pnrOpenEnv, dir)
	actual, err := os.ReadFile(filepath.Join(dir, "actual"))
	if err != nil || len(actual) != pnrN {
		t.Fatalf("the tracee reported %d opens (%v), want %d", len(actual), err, pnrN)
	}
	real, _ := filepath.EvalSymlinks(dir)
	rec := pnrRecordedOpens(rc)
	wrong, missing := 0, 0
	for i := 0; i < pnrN; i++ {
		got, other := string(actual[i]), "A"
		if got == "A" {
			other = "B"
		}
		if rec[filepath.Join(real, fmt.Sprintf("p%04d_%s", i, other))] {
			wrong++
		}
		if !rec[filepath.Join(real, fmt.Sprintf("p%04d_%s", i, got))] {
			missing++
		}
	}
	if wrong != 0 || missing != 0 {
		t.Fatalf("%d of %d racing opens recorded under the file the tracee did not get, %d not recorded at all (%d opens recorded)", wrong, pnrN, missing, len(rec))
	}
}

func TestEBPFUnlinkRaceControlWithoutVerificationLosesIt(t *testing.T) {
	prev := ebpfVerifyNames
	ebpfVerifyNames = false
	t.Cleanup(func() { ebpfVerifyNames = prev })
	wrong, _, _, _ := ebpfUnlinkRace(t)
	if wrong == 0 {
		t.Fatalf("0 of %d racing unlinks mis-recorded with verification off: this test cannot fail", pnrN)
	}
	t.Logf("control: %d of %d mis-recorded with verification off", wrong, pnrN)
}
