// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A ptrace run that writes a temporary and renames it over an existing output
// (the shape of every editor save, sed -i, Go and Cargo). The write is recorded
// under the temporary's name and the destination has only a rename record, so
// by name the destination counts for nothing. Its mtime comes from the coarse
// clock and can sit a tick before the start (#15639), and then it was dropped
// as pre-existing with nothing in the attestation saying so: TestIOChannelMatrix
// ptrace/rename-over on Linux 6.1 (run 40472143016). The tracer must bind the
// write to the file it reached, so the file at the destination is known
// written whatever its name.
//
// The lag is set exactly (Chtimes and the coarse start reading), so no kernel
// timing is involved.
func TestPtraceRenameOverAWrittenTemporaryIsAProductInTheLagWindow(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "output.bin")
	if err := os.WriteFile(out, []byte("stale bytes from before the trace\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	sh := copyExecutable(t, "sh", bin)
	mv := copyExecutable(t, "mv", bin)
	rc := runPtraceOnly(t, dir, []string{sh, "-c", "printf built > output.bin.tmp && " + mv + " output.bin.tmp output.bin"})

	// The coarse clock stamped the file a moment before the fine start.
	start := rc.traceStartTime
	rc.traceStartCoarse = start.Add(-lagTick)
	inWindow := start.Add(-500 * time.Microsecond)
	if err := os.Chtimes(out, inWindow, inWindow); err != nil {
		t.Fatal(err)
	}
	e, ok := rc.TraceOutputs()[out]
	if !ok {
		t.Fatalf("%s, renamed over from a temporary the command wrote, was dropped in the lag window: products %v", out, keysUnder(rc.TraceOutputs(), dir))
	}
	if e.Digest == nil {
		t.Fatalf("%s is a product without a digest (%s)", out, e.Source)
	}
}

// The other side: mv of a file the command never wrote over an existing name
// stays strict, so a pre-existing file moved into place is no product.
func TestPtraceRenameOfAnUnwrittenFileStaysStrict(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "output.bin")
	src := filepath.Join(dir, "staged.bin")
	for _, p := range []string{out, src} {
		if err := os.WriteFile(p, []byte("from before the trace\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "bin")
	sh := copyExecutable(t, "sh", bin)
	mv := copyExecutable(t, "mv", bin)
	rc := runPtraceOnly(t, dir, []string{sh, "-c", mv + " staged.bin output.bin"})
	start := rc.traceStartTime
	rc.traceStartCoarse = start.Add(-lagTick)
	inWindow := start.Add(-500 * time.Microsecond)
	if err := os.Chtimes(out, inWindow, inWindow); err != nil {
		t.Fatal(err)
	}
	if _, ok := rc.TraceOutputs()[out]; ok {
		t.Fatalf("a pre-existing file moved into place became a product: %v", keysUnder(rc.TraceOutputs(), dir))
	}
}
