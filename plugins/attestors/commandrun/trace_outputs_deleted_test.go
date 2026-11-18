// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// A temp file a build creates and deletes before it ends is not an output
// (Cole, 2026-11-13). The file system at export decides, not a name: the
// path is in the product list only if something is at it when the trace is
// exported. The count of what was left out is recorded, never silent.

func sha(hex string) cryptoutil.DigestSet {
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: 5}: hex} // 5 = crypto.SHA256
}

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// goneDir returns a path under the test's own temp dir that nothing creates,
// so "absent at export" is a fact about this test and not about whatever else
// is in /tmp on the machine (#19712).
func goneDir(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(t.TempDir(), name)
}

func writeReal(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Go cold build: thousands of $WORK files written with a write-tap digest and
// removed by one RemoveAll of the work dir; the binary is renamed into place.
func TestTraceOutputs_DeletedWorkDirIsNotAProduct(t *testing.T) {
	workdir := t.TempDir()
	scratch := goneDir(t, "go-build123")
	bin := filepath.Join(workdir, "bin", "server")
	writeReal(t, bin, "ELF")
	const n = 500
	writes := make([]FileWrite, 0, n+1)
	digests := map[string]cryptoutil.DigestSet{}
	for i := range n {
		p := fmt.Sprintf("%s/b%03d/_pkg_.a", scratch, i)
		writes = append(writes, FileWrite{Path: p, Bytes: 10})
		digests[p] = sha(hex64)
	}
	writes = append(writes, FileWrite{Path: scratch + "/b001/exe/a.out", Bytes: 3})
	rc := &CommandRun{
		traceeWorkdir: workdir,
		Processes: []ProcessInfo{{ProcessID: 10, WrittenDigests: digests, FileOps: &FileActivity{
			Writes:  writes,
			Renames: []FileRename{{OldPath: scratch + "/b001/exe/a.out", NewPath: "bin/server"}},
			Deletes: []FileDelete{{Path: scratch}},
		}}},
	}
	out := rc.TraceOutputs()
	if _, ok := out[bin]; !ok || len(out) != 1 {
		t.Fatalf("want only %s, got %d entries: %v", bin, len(out), keys(out))
	}
	if got := rc.productsDeleted; len(got) != n+1 {
		t.Errorf("dropped %d, want %d (the %d scratch files and the renamed-away temp name)", len(got), n+1, n)
	}
	if rc.productsDeletedObserved != n+1 {
		t.Errorf("observed %d, want %d: the RemoveAll of the work dir is an ancestor delete of each", rc.productsDeletedObserved, n+1)
	}
}

// C: cc1 and as write /tmp/ccXXXX.s and .o, the driver unlinks them, ld
// writes the output.
func TestTraceOutputs_CCTempFilesAreNotProducts(t *testing.T) {
	workdir := t.TempDir()
	scratch := goneDir(t, "cc")
	app := filepath.Join(workdir, "app")
	writeReal(t, app, "ELF")
	rc := &CommandRun{
		traceeWorkdir: workdir,
		Processes: []ProcessInfo{
			{ProcessID: 1, FileOps: &FileActivity{
				Writes:  []FileWrite{{Path: scratch + "/ccAbC123.s", Bytes: 9}, {Path: scratch + "/ccXyZ456.o", Bytes: 9}},
				Deletes: []FileDelete{{Path: scratch + "/ccAbC123.s"}, {Path: scratch + "/ccXyZ456.o"}},
			}},
			{ProcessID: 2, FileOps: &FileActivity{Writes: []FileWrite{{Path: app, Bytes: 3}}}},
		},
	}
	out := rc.TraceOutputs()
	if len(out) != 1 {
		t.Fatalf("want only the linked output, got %v", keys(out))
	}
	if _, ok := out[app]; !ok {
		t.Fatalf("%s missing: %v", app, keys(out))
	}
	if len(rc.productsDeleted) != 2 || rc.productsDeletedObserved != 2 {
		t.Errorf("dropped %v observed %d, want 2 and 2", rc.productsDeleted, rc.productsDeletedObserved)
	}
}

// A build that deletes a path and writes it again keeps the final file.
func TestTraceOutputs_DeletedThenRecreatedStays(t *testing.T) {
	workdir := t.TempDir()
	p := filepath.Join(workdir, "out.txt")
	writeReal(t, p, "final")
	rc := &CommandRun{
		traceeWorkdir: workdir,
		Processes: []ProcessInfo{{ProcessID: 1, FileOps: &FileActivity{
			Writes:  []FileWrite{{Path: p, Bytes: 3}, {Path: p, Bytes: 5}},
			Deletes: []FileDelete{{Path: p}},
		}}},
	}
	out := rc.TraceOutputs()
	if _, ok := out[p]; !ok {
		t.Fatalf("recreated %s dropped: %v", p, keys(out))
	}
	if len(rc.productsDeleted) != 0 {
		t.Errorf("dropped %v, want nothing", rc.productsDeleted)
	}
}

// A failed build: it deleted its temp files, then exited non-zero. The same
// rule holds; the exit code does not change what is on disk.
func TestTraceOutputs_DeletedThenBuildFails(t *testing.T) {
	workdir := t.TempDir()
	scratch := goneDir(t, "cc")
	partial := filepath.Join(workdir, "partial.o")
	writeReal(t, partial, "half")
	rc := &CommandRun{
		ExitCode:      2,
		traceeWorkdir: workdir,
		Processes: []ProcessInfo{{ProcessID: 1, FileOps: &FileActivity{
			Writes:  []FileWrite{{Path: scratch + "/ccGone.o", Bytes: 9}, {Path: partial, Bytes: 4}},
			Deletes: []FileDelete{{Path: scratch + "/ccGone.o"}},
		}}},
	}
	out := rc.TraceOutputs()
	if _, ok := out[partial]; !ok || len(out) != 1 {
		t.Fatalf("want only the surviving %s, got %v", partial, keys(out))
	}
	if !slices.Equal(rc.productsDeleted, []string{scratch + "/ccGone.o"}) {
		t.Errorf("dropped %v", rc.productsDeleted)
	}
}

// A file that existed before the build and was deleted by it is a deletion,
// not a product; it is counted apart so the drop says what it was.
func TestTraceOutputs_PreexistingFileDeletedIsCountedApart(t *testing.T) {
	workdir := t.TempDir()
	old := filepath.Join(workdir, "stale.log")
	rc := &CommandRun{
		traceeWorkdir: workdir,
		prePaths:      map[string]struct{}{old: {}},
		Processes: []ProcessInfo{{ProcessID: 1, FileOps: &FileActivity{
			Writes:  []FileWrite{{Path: old, Bytes: 1}},
			Deletes: []FileDelete{{Path: old}},
		}}},
	}
	if out := rc.TraceOutputs(); len(out) != 0 {
		t.Fatalf("want no products, got %v", keys(out))
	}
	if len(rc.productsDeleted) != 1 || rc.productsDeletedPreexisting != 1 {
		t.Errorf("dropped %v preexisting %d", rc.productsDeleted, rc.productsDeletedPreexisting)
	}
}

// Gone and nothing in the trace says who removed it: still dropped (the file
// system decides), and counted as unobserved so a reader can tell the trace
// did not see the removal.
func TestTraceOutputs_GoneWithNoDeleteRecordIsUnobserved(t *testing.T) {
	workdir := t.TempDir()
	gone := goneDir(t, "x") + "/y"
	rc := &CommandRun{
		traceeWorkdir: workdir,
		Processes: []ProcessInfo{{ProcessID: 1, WrittenDigests: map[string]cryptoutil.DigestSet{gone: sha(hex64)},
			FileOps: &FileActivity{Writes: []FileWrite{{Path: gone, Bytes: 1}}}}},
	}
	if out := rc.TraceOutputs(); len(out) != 0 {
		t.Fatalf("want no products, got %v", keys(out))
	}
	if len(rc.productsDeleted) != 1 || rc.productsDeletedObserved != 0 {
		t.Errorf("dropped %v observed %d, want 1 and 0", rc.productsDeleted, rc.productsDeletedObserved)
	}
}

// A path the process cannot stat for a reason other than absence is not
// known to be gone, so it stays in the list for the product attestor. A
// process that reads through a mode-0 directory (root) finds the file, which
// stays too: the assertion holds either way, so nothing here skips.
func TestTraceOutputs_UnreadableIsNotTreatedAsDeleted(t *testing.T) {
	workdir := t.TempDir()
	dir := filepath.Join(workdir, "locked")
	p := filepath.Join(dir, "out")
	writeReal(t, p, "x")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	rc := &CommandRun{
		traceeWorkdir: workdir,
		Processes:     []ProcessInfo{{ProcessID: 1, WrittenDigests: map[string]cryptoutil.DigestSet{p: sha(hex64)}, FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: 1}}}}},
	}
	out := rc.TraceOutputs()
	if _, ok := out[p]; !ok {
		t.Fatalf("a path that could not be statted was dropped as deleted: %v", keys(out))
	}
	if len(rc.productsDeleted) != 0 {
		t.Errorf("dropped %v", rc.productsDeleted)
	}
}

// The count lands in the summary diagnostics, additive and omitted at zero.
func TestRecordProductsDeleted_Diagnostics(t *testing.T) {
	rc := &CommandRun{
		Summary:                    &TraceSummary{},
		productsDeleted:            []string{"/tmp/a", "/tmp/b", "/w/c"},
		productsDeletedObserved:    2,
		productsDeletedPreexisting: 1,
	}
	rc.recordProductsUnprovenFrom(nil, false)
	d := rc.Summary.Diagnostics
	if d.ProductsDeletedBeforeEnd != 3 || d.ProductsDeletedObserved != 2 || d.ProductsDeletedPreexisting != 1 {
		t.Errorf("diagnostics %+v", d)
	}
	if !slices.Equal(d.ProductsDeletedPaths, []string{"/tmp/a", "/tmp/b", "/w/c"}) {
		t.Errorf("paths %v", d.ProductsDeletedPaths)
	}
}
