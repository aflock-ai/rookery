// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package commandrun

import (
	"crypto"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// A file the command opened for write, with no write the trace saw reach it,
// whose ctime sits after the coarse start but before the fine one, cannot be
// told from a file the harness wrote a tick before the start (#15677), so it
// is not a product. Before this it was also not anything: the written-and-read
// branch of TraceOutputs dropped it with a bare continue and the run recorded
// no gap (Adobe: cp --reflink=auto, FICLONE into the destination, then
// sha256sum). It is named under GapProductsDropped instead.

// droppedFixture makes one file and returns the trace's fine and coarse
// starts placed around its ctime: after it by after, the coarse reading
// lagging the fine one by lag.
func droppedFixture(t *testing.T, after, lag time.Duration) (dir, p string, start, coarse time.Time) {
	t.Helper()
	dir = t.TempDir()
	p = filepath.Join(dir, "worker-jar", "x.jar")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := identityFromInfo(info)
	if !ok {
		t.Skip("this platform's stat reports no ctime")
	}
	ctime := time.Unix(id.ctimeSec, id.ctimeNsec)
	start = ctime.Add(after)
	return dir, p, start, start.Add(-lag)
}

func readDigest(p string) map[string]cryptoutil.DigestSet {
	return map[string]cryptoutil.DigestSet{p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hexSHA256([]byte("jar"))}}
}

func TestOpenedForWriteAndChangedInTheLagWindowIsANamedGap(t *testing.T) {
	for _, read := range []bool{true, false} {
		name := "read back"
		if !read {
			name = "never read"
		}
		t.Run(name, func(t *testing.T) {
			dir, p, start, coarse := droppedFixture(t, 2*time.Millisecond, 4*time.Millisecond)
			proc := ProcessInfo{ProcessID: 1, FileOps: &FileActivity{Writes: []FileWrite{{Path: p}}}}
			if read {
				proc.OpenedFiles = readDigest(p)
			}
			rc := &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc}}
			rc.Summary = &TraceSummary{}
			rc.Summary.Coverage = deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF})
			if _, ok := rc.TraceOutputs()[p]; ok {
				t.Fatalf("a file only opened for write, changed inside the lag window, became a product")
			}
			if !slices.Equal(rc.productsDropped, []string{p}) {
				t.Fatalf("dropped = %v, want [%s]: the file was left out silently", rc.productsDropped, p)
			}
			rc.recordProductsUnproven(nil)
			if d := rc.Summary.Diagnostics; d.ProductsDropped != 1 || !slices.Equal(d.ProductsDroppedPaths, []string{p}) {
				t.Fatalf("diagnostics: %d %v", d.ProductsDropped, d.ProductsDroppedPaths)
			}
			if g, ok := gapKinds(rc.Summary.Coverage)[GapProductsDropped]; !ok || g.Count != 1 {
				t.Fatalf("want a %s gap with count 1: %+v", GapProductsDropped, rc.Summary.Coverage.Gaps)
			}
		})
	}
}

// A file unchanged since well before the start is pre-existing: a write
// record by name changes nothing, and nothing is named.
func TestOpenedForWriteButUnchangedSinceBeforeTheStartIsNoGap(t *testing.T) {
	dir, p, start, coarse := droppedFixture(t, time.Hour, 4*time.Millisecond)
	proc := ProcessInfo{ProcessID: 1, OpenedFiles: readDigest(p), FileOps: &FileActivity{Writes: []FileWrite{{Path: p}}}}
	rc := &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: []ProcessInfo{proc}}
	if out := rc.TraceOutputs(); len(out) != 0 || len(rc.productsDropped) != 0 {
		t.Fatalf("an untouched pre-existing file: outputs %v, dropped %v", out, rc.productsDropped)
	}
}

// A file the command only read has no write record: a material, never a
// product and never a dropped one, whatever its times.
func TestReadOnlyFileInTheLagWindowIsNeitherProductNorGap(t *testing.T) {
	dir, p, start, coarse := droppedFixture(t, 2*time.Millisecond, 4*time.Millisecond)
	proc := ProcessInfo{ProcessID: 1, OpenedFiles: readDigest(p)}
	rc := &CommandRun{writtenFilesSeen: true, traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: []ProcessInfo{proc}}
	if out := rc.TraceOutputs(); len(out) != 0 || len(rc.productsDropped) != 0 {
		t.Fatalf("a read-only file: outputs %v, dropped %v", out, rc.productsDropped)
	}
}
