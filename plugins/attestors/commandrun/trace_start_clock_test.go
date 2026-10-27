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
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Whether a file is a product is decided, when no write digest is available,
// by comparing its mtime with the instant the trace started (#15639). A file's
// mtime comes from the kernel's coarse clock, which lags the fine clock the
// start reading came from by up to a tick, so a file written a moment after
// the start could carry an mtime before it and be dropped as pre-existing.
// These tests pin the rule with exact mtimes (Chtimes), so no kernel timing is
// involved: a recorded write is judged against a coarse reading taken beside
// the start, and nothing else changes.

const lagTick = 4 * time.Millisecond

// lagCoarseOf holds, per fine start lagNow returned, a coarse reading taken
// just before it.
var lagCoarseOf sync.Map

// lagNow is a trace start for these tests: the fine clock, with a coarse
// reading taken beside it (lagCoarse), as runCmd takes them.
func lagNow() time.Time {
	c := coarseNow()
	s := time.Now()
	lagCoarseOf.Store(s.UnixNano(), c)
	return s
}

// lagCoarse is the coarse start paired with start: a tick behind it, or the
// real coarse reading lagNow took if that is further behind. A file the test
// makes after start gets its ctime from the real coarse clock, which on a
// busy VM lags the fine one by more than a tick (kernel matrix, ubuntu 22.04,
// Linux 5.15): judged against the synthetic tick alone it would look
// unchanged since before the start.
func lagCoarse(start time.Time) time.Time {
	tick := start.Add(-lagTick)
	if v, ok := lagCoarseOf.Load(start.UnixNano()); ok {
		if c := v.(time.Time); !c.IsZero() && c.Before(tick) { //nolint:forcetypeassert // only lagNow stores here
			return c
		}
	}
	return tick
}

// clockWorkspace is a workspace with one file whose mtime is set exactly.
func clockWorkspace(t *testing.T, name string, mtime time.Time) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("built by the command\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

// recordedWriteTo is one process's record of a write to path. bytes is what
// the kernel reported the write transferred: 0 is an open for write, or a link
// or rename destination, which says nothing about whether the file changed.
func recordedWriteTo(path string, bytes int) []ProcessInfo {
	return []ProcessInfo{{
		ProcessID: 1,
		Program:   "/usr/bin/cc",
		FileOps:   &FileActivity{Writes: []FileWrite{{Path: path, Bytes: bytes}}},
	}}
}

const countedWrite = 4096

// requireCtime skips where a stat reports no change time (Windows' os.Stat):
// there a counted write admits the file whatever its times say.
func requireCtime(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := identityFromInfo(info); !ok {
		t.Skip("this platform's stat reports no ctime")
	}
}

// A write the kernel completed (a byte count) whose file's mtime is behind the
// fine start reading but not behind the coarse one taken beside it is the
// command's output: the bytes were written, whatever clock stamped the file.
func TestRecordedWriteInTheClockLagWindowIsAProduct(t *testing.T) {
	start := lagNow()
	coarse := lagCoarse(start)
	mtime := start.Add(-500 * time.Microsecond) // after the coarse reading, before the fine one
	dir, out := clockWorkspace(t, "output.bin", mtime)

	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: recordedWriteTo(out, countedWrite)}
	got := rc.TraceOutputs()
	if _, ok := got[out]; !ok {
		t.Fatalf("a counted write with mtime %s before the fine start (inside the %s lag) was dropped as pre-existing: %v",
			start.Sub(mtime), lagTick, got)
	}
}

// A file unchanged since before the coarse reading is still pre-existing,
// whatever write record names it: its ctime, which the kernel sets on every
// change and utimensat cannot set back, is before the start. (Its mtime alone
// decides nothing: a copy that keeps its source's mtime was written.)
func TestRecordedWriteBeforeTheCoarseStartIsNotAProduct(t *testing.T) {
	mtime := time.Now().Add(-time.Hour)
	dir, out := clockWorkspace(t, "stale.bin", mtime)
	requireCtime(t, out)
	start := time.Now().Add(100 * time.Millisecond) // after the file's ctime
	coarse := lagCoarse(start)

	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: recordedWriteTo(out, countedWrite)}
	if got := rc.TraceOutputs(); len(got) != 0 {
		t.Fatalf("a file last modified before the coarse start was emitted as a product: %v", got)
	}
}

// With no coarse reading (a platform without the clock) the fine start stands,
// exactly as before: a file last changed (ctime) a moment before it is not a
// product, whatever write record names it.
func TestRecordedWriteWithoutACoarseStartUsesTheFineStart(t *testing.T) {
	dir, out := clockWorkspace(t, "output.bin", time.Now())
	requireCtime(t, out)
	start := time.Now().Add(100 * time.Millisecond) // after the file's ctime
	if err := os.Chtimes(out, start.Add(-500*time.Microsecond), start.Add(-500*time.Microsecond)); err != nil {
		t.Fatal(err)
	}

	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, Processes: recordedWriteTo(out, countedWrite)}
	if got := rc.TraceOutputs(); len(got) != 0 {
		t.Fatalf("without a coarse start the fine start must decide: %v", got)
	}
}

// An open for write, a link destination and a rename destination all record a
// write of 0 bytes: they say the command touched the NAME, not that it changed
// the file. A file the harness (or anything else) wrote a moment before the
// command started, and that the command only opened O_RDWR (a lock file, a
// database it read), carries an mtime inside the lag window. Judging that
// record against the coarse start would sign an untouched file as a product, so
// it keeps the fine start (#15677 review).
func TestUntouchedFileOpenedForWriteInTheLagWindowIsNotAProduct(t *testing.T) {
	start := lagNow()
	coarse := lagCoarse(start)
	dir, path := clockWorkspace(t, "state.lock", start.Add(-500*time.Microsecond))

	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: recordedWriteTo(path, 0)}
	if got := rc.TraceOutputs(); len(got) != 0 {
		t.Fatalf("an untouched file opened for write (record of 0 bytes) became a product: %v", got)
	}
}

// The same file, with the command having written to it: now it is the output.
func TestTheSameFileWithACountedWriteIsAProduct(t *testing.T) {
	start := lagNow()
	coarse := lagCoarse(start)
	dir, path := clockWorkspace(t, "state.lock", start.Add(-500*time.Microsecond))

	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: recordedWriteTo(path, countedWrite)}
	if _, ok := rc.TraceOutputs()[path]; !ok {
		t.Fatalf("a file the command wrote bytes to was dropped inside the lag window")
	}
}

// One path with both kinds of record is judged by the stronger: a process that
// only opened it and another that wrote it.
func TestACountedWriteByAnyProcessWidensTheFloorForThePath(t *testing.T) {
	start := lagNow()
	coarse := lagCoarse(start)
	dir, path := clockWorkspace(t, "shared.out", start.Add(-500*time.Microsecond))

	procs := append(recordedWriteTo(path, 0), ProcessInfo{
		ProcessID: 2,
		Program:   "/usr/bin/cc",
		FileOps:   &FileActivity{Writes: []FileWrite{{Path: path, Bytes: countedWrite}}},
	})
	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse, Processes: procs}
	if _, ok := rc.TraceOutputs()[path]; !ok {
		t.Fatalf("a counted write by one process did not count for the path")
	}
}

// The survivor walk has no write record to lean on, so it stays strict: a file
// the harness wrote just before the start, inside the lag window, is not
// turned into a product.
func TestTheSurvivorWalkStaysStrictInsideTheLagWindow(t *testing.T) {
	start := lagNow()
	coarse := lagCoarse(start)
	dir, path := clockWorkspace(t, "input.bin", start.Add(-500*time.Microsecond))

	rc := &CommandRun{traceeWorkdir: dir, traceStartTime: start, traceStartCoarse: coarse}
	if got := rc.TraceOutputs(); len(got) != 0 {
		t.Fatalf("a file with no write record inside the lag window became a product (%s): %v", path, got)
	}
}

// A file the command both read and wrote is an intermediate unless it survives
// as written in the window; the window test uses the same floor.
func TestReadAndWrittenFileInTheLagWindowIsAProduct(t *testing.T) {
	start := lagNow()
	coarse := lagCoarse(start)
	dir, out := clockWorkspace(t, "config.lock", start.Add(-500*time.Microsecond))

	rc := &CommandRun{
		traceeWorkdir:  dir,
		traceStartTime: start, traceStartCoarse: coarse,
		Processes: []ProcessInfo{{
			ProcessID:   1,
			OpenedFiles: map[string]cryptoutil.DigestSet{out: {cryptoutil.DigestValue{Hash: crypto.SHA256}: "abc"}},
			FileOps:     &FileActivity{Writes: []FileWrite{{Path: out, Bytes: countedWrite}}},
		}},
	}
	if _, ok := rc.TraceOutputs()[out]; !ok {
		t.Fatalf("a file the command read and wrote inside the lag window was demoted to an intermediate")
	}
}

// The wall clock moving backwards relative to the monotonic clock during the
// run is what breaks any mtime-against-start comparison. Only the backward
// direction matters: a forward step makes later files look newer.
func TestClockSteppedBack(t *testing.T) {
	cases := []struct {
		name       string
		wall, mono time.Duration
		want       time.Duration
	}{
		{"no step", 10 * time.Second, 10 * time.Second, 0},
		{"a hair of rounding", 10*time.Second - time.Millisecond, 10 * time.Second, 0},
		{"wall stepped back two seconds", 8 * time.Second, 10 * time.Second, 2 * time.Second},
		{"wall stepped forward is harmless", 12 * time.Second, 10 * time.Second, 0},
		{"just over the threshold", 10*time.Second - clockStepThreshold - time.Nanosecond, 10 * time.Second, clockStepThreshold + time.Nanosecond},
		{"exactly the threshold", 10*time.Second - clockStepThreshold, 10 * time.Second, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clockSteppedBack(tc.wall, tc.mono); got != tc.want {
				t.Fatalf("clockSteppedBack(wall=%s, mono=%s) = %s, want %s", tc.wall, tc.mono, got, tc.want)
			}
		})
	}
}

// Both readings of a Time from time.Now carry the monotonic clock, so a run
// that sees no step reports none.
func TestNoClockStepIsReportedOnAnOrdinaryRun(t *testing.T) {
	start := lagNow()
	time.Sleep(2 * time.Millisecond)
	if back := clockSteppedSince(start, time.Now()); back != 0 {
		t.Fatalf("an ordinary run reported the wall clock stepping back by %s", back)
	}
	// A start without a monotonic reading (stripped by Round(0)) cannot be
	// compared and reports no step rather than a false one.
	if back := clockSteppedSince(start.Round(0), time.Now()); back != 0 {
		t.Fatalf("a start with no monotonic reading reported a step of %s", back)
	}
}

// A step is a named, counted gap, and its absence adds none.
func TestClockStepIsACoverageGap(t *testing.T) {
	in := traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{ClockSteppedBackMs: 2000},
	}
	var found *TraceGap
	gaps := deriveTraceCoverage(in).Gaps
	for i, g := range gaps {
		if g.Kind == GapClockSteppedBack {
			found = &gaps[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("a wall clock that stepped back 2s during the run left no %s gap", GapClockSteppedBack)
	}
	if found.Count == 0 || found.Detail == "" {
		t.Fatalf("the gap must be counted and say what it affects: %+v", found)
	}

	in.Diagnostics = TraceDiagnostics{}
	for _, g := range deriveTraceCoverage(in).Gaps {
		if g.Kind == GapClockSteppedBack {
			t.Fatalf("a run with no clock step reported %s", GapClockSteppedBack)
		}
	}
}
