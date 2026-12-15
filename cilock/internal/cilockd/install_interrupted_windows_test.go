// Copyright 2026 TestifySec, Inc.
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

// jade:ring local

package cilockd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// An install killed (or a machine rebooted) between two steps runs no
// recordPartial (#25420 item 2). Whichever step was the last to finish,
// uninstall must remove what is there, and an install must then run clean.
// Before the intent record, every stop after the state root and before the
// record step left directories with no record: install refused them and
// uninstall refused for want of a record.
func TestAnInstallKilledAfterAnyStepCanBeUninstalledAndRetried(t *testing.T) {
	plan := filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)
	root := slices.IndexFunc(plan, func(s PlanStep) bool {
		return s.Op == OpMkdir && s.Root == RootProgramData && s.Path == installDir
	})
	rec := slices.IndexFunc(plan, func(s PlanStep) bool { return s.Op == OpWriteRecord })
	if root < 0 || rec < root+2 {
		t.Fatalf("the plan no longer makes the state root first and the record after other steps: %+v", plan)
	}
	for k := root; k < rec; k++ {
		t.Run(fmt.Sprintf("after step %d %s %s", k+1, plan[k].Op, plan[k].Path), func(t *testing.T) {
			r := newRig(t)
			in := r.installer(nil)
			in.stopAfter = func(i int) bool { return i == k }
			if err := in.Run(plan); !errors.Is(err, errStoppedForTest) {
				t.Fatalf("the install was not stopped after step %d: %v\n%s", k+1, err, r.log(in))
			}
			got, err := readRecordAt(r.state("install.json"))
			if err != nil {
				t.Fatalf("no usable record after the install was killed: %v", err)
			}
			// The record names every step of the plan, made yet or not.
			for _, s := range plan[root:rec] {
				e, _ := plannedEntry(s)
				if !slices.Contains(got.Created, e) {
					t.Errorf("the record does not name %s\\%s: %+v", e.Root, e.Path, got.Created)
				}
			}
			again := r.installer(nil)
			if err := again.Run(plan); err == nil || !strings.Contains(err.Error(), "uninstall first") {
				t.Errorf("an install over a killed install was not sent to uninstall: %v", err)
			}
			if un, err := r.uninstall(""); err != nil {
				t.Fatalf("uninstall after a killed install: %v\n%s", err, r.log(un))
			}
			if exists(r.state()) || exists(r.files()) {
				t.Fatalf("the killed install was not removed: state %v files %v", listAll(t, r.pd), listAll(t, r.pf))
			}
			r.install(nil)
			if _, err := readRecordAt(r.state("install.json")); err != nil {
				t.Errorf("the retried install wrote no record: %v", err)
			}
		})
	}
}

// The one window writeIntent cannot close: killed after the state root exists
// and before its record is renamed into place, perhaps with the record's
// temporary file written. A state root with no record holds nothing of the
// plan's, so the next install takes it (and removes that temporary file as
// its own), and uninstall after it removes everything.
func TestAnInstallKilledBeforeItsFirstRecordIsTakenOverByTheNextInstall(t *testing.T) {
	for _, withTemp := range []bool{false, true} {
		t.Run(fmt.Sprintf("temporary record left %v", withTemp), func(t *testing.T) {
			r := newRig(t)
			if _, err := ensureDirStrict(r.state(), stateRootSDDL(mustServiceSID(t)), mustServiceSID(t)); err != nil {
				t.Fatal(err)
			}
			if withTemp {
				plantInstallTemp(t, r.state(recordFile+".0123456789abcdef.tmp"))
			}
			if un, err := r.uninstall(""); err != nil && !withTemp {
				t.Fatalf("uninstall over a bare state root: %v\n%s", err, r.log(un))
			}
			r.install(nil)
			if exists(r.state(recordFile + ".0123456789abcdef.tmp")) {
				t.Error("the install kept a temporary record a killed install left")
			}
			if un, err := r.uninstall(""); err != nil {
				t.Fatalf("uninstall: %v\n%s", err, r.log(un))
			}
			if exists(r.state()) || exists(r.files()) {
				t.Errorf("left after uninstall: state %v files %v", listAll(t, r.pd), listAll(t, r.pf))
			}
		})
	}
}

// Killed inside a step: the binary's or the record's temporary copy sits beside
// where the file would have gone. Uninstall removes it with the entry it
// belongs to, and leaves a file that only looks similar.
func TestUninstallRemovesTheTemporaryCopiesAKilledInstallLeft(t *testing.T) {
	plan := filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)
	pf := slices.IndexFunc(plan, func(s PlanStep) bool { return s.Op == OpMkdir && s.Root == RootProgramFiles })
	r := newRig(t)
	in := r.installer(nil)
	in.stopAfter = func(i int) bool { return i == pf }
	if err := in.Run(plan); !errors.Is(err, errStoppedForTest) {
		t.Fatalf("not stopped: %v", err)
	}
	plantInstallTemp(t, r.files(binaryFile+".fedcba9876543210.tmp"))
	plantInstallTemp(t, r.state(recordFile+".0123456789abcdef.tmp"))
	if un, err := r.uninstall(""); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.log(un))
	}
	if exists(r.state()) || exists(r.files()) {
		t.Fatalf("left after uninstall: state %v files %v", listAll(t, r.pd), listAll(t, r.pf))
	}
}

func TestIsStaleTemp(t *testing.T) {
	for name, want := range map[string]bool{
		"install.json.0123456789abcdef.tmp":  true,
		"INSTALL.JSON.0123456789ABCDEF.TMP":  true,
		"cilock.exe.fedcba9876543210.tmp":    false, // another file's copy
		"install.json.0123456789abcde.tmp":   false,
		"install.json.0123456789abcdefg.tmp": false,
		"install.json.0123456789abcdeg.tmp":  false,
		"install.json.tmp":                   false,
		"install.json":                       false,
		"install.json.0123456789abcdef.bak":  false,
		"xinstall.json.0123456789abcdef.tmp": false,
	} {
		if got := isStaleTemp(name, recordFile); got != want {
			t.Errorf("isStaleTemp(%q) = %v, want %v", name, got, want)
		}
	}
}

// plantInstallTemp writes a file the way the installer's temporary copies are
// written: owned by Administrators, with the administrators-only descriptor.
func plantInstallTemp(t *testing.T, p string) {
	t.Helper()
	if err := createFile(p, adminFileSDDL, func(w io.Writer) error { _, err := w.Write([]byte("partial")); return err }); err != nil {
		t.Fatal(err)
	}
}

// A step that fails (not a killed process) replaces the intent record with
// exactly what the install made, so the record still proves what was
// cilockd's: place-binary fails here, after both install directories exist and
// before the binary or any state tree does.
func TestAFailedInstallRecordsOnlyWhatItMade(t *testing.T) {
	r := newRig(t)
	in := r.installer(nil)
	in.Image = nil
	if err := in.Run(filterPlan(OpRequireElevated, OpMkdir, OpPlaceBinary, OpWriteRecord)); err == nil {
		t.Fatal("the install did not fail")
	}
	got, err := readRecordAt(r.state("install.json"))
	if err != nil {
		t.Fatalf("no usable record after a failed install: %v\n%s", err, in.Log.(*bytes.Buffer))
	}
	want := []RecordEntry{
		{Root: RootProgramData, Path: installDir, Kind: KindDir},
		{Root: RootProgramFiles, Path: installDir, Kind: KindDir},
		{Root: RootProgramData, Path: installDir + `\` + recordFile, Kind: KindFile},
	}
	if !slices.Equal(got.Created, want) {
		t.Errorf("record after a failed install\n got %+v\nwant %+v", got.Created, want)
	}
	if ents, _ := os.ReadDir(r.state()); len(ents) != 1 {
		t.Errorf("the state root holds more than the record (a temporary file left?): %v", ents)
	}
}

// replaceFileAtomic swaps a whole file for a whole file and leaves no
// temporary file; createFileAtomic still never replaces.
func TestReplaceFileAtomicReplacesWhole(t *testing.T) {
	needElevated(t)
	d := tmpDir(t)
	dest := filepath.Join(d, "install.json")
	if err := createFileAtomic(dest, adminFileSDDL, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := replaceFileAtomic(dest, adminFileSDDL, []byte("second")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "second" {
		t.Errorf("content %q, want second", b)
	}
	if err := createFileAtomic(dest, adminFileSDDL, []byte("third")); err == nil {
		t.Error("createFileAtomic replaced an existing file")
	}
	if ents, _ := os.ReadDir(d); len(ents) != 1 {
		t.Errorf("a temporary file was left: %v", ents)
	}
}
