// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package leanbuild builds a Lean model's executable for a differential test
// and hands the test a private copy of it.
//
// Two test binaries of one `go test ./...` run at the same time (cilock/cli
// and cilock/internal/options both build formal/cilock-ci's cilock-ci-eval).
// Each ran `lake build` in the same .lake directory and then executed the
// shared .lake/build/bin path, so one could exec while the other's build had
// the file missing: "fork/exec …/cilock-ci-eval: no such file or directory",
// after a `lake build` that exited 0. That ejected #12445 from the merge queue.
//
// Build holds an exclusive lock on <dir>/.lake/go-test-build.lock across the
// build and a copy of the binary into the test's temp directory, and returns
// the copy, so no other build can touch what the test executes.
//
// It is test infrastructure: only tests may import it.
package leanbuild

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Build runs `lake build target` in dir (the Lean project) and returns a
// private copy of dir/.lake/build/bin/<target> in t.TempDir(). It skips the
// test when lake is not on PATH, and fails it when the build or the copy
// fails.
func Build(t testing.TB, dir, target string) string {
	t.Helper()
	lake, err := exec.LookPath("lake")
	if err != nil {
		t.Skipf("`lake` not on PATH, so %s cannot be built from the current model; install elan", target)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".lake"), 0o750); err != nil {
		t.Fatalf("create %s/.lake: %v", dir, err)
	}
	unlock, err := lockFile(filepath.Join(dir, ".lake", "go-test-build.lock"))
	if err != nil {
		t.Fatalf("lock %s/.lake for the build: %v", dir, err)
	}
	defer unlock()

	build := exec.Command(lake, "build", target) //nolint:gosec // G204: lake is resolved by LookPath and target is a test's literal
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("lake build %s: %v\n%s", target, err, out)
	}
	private := filepath.Join(t.TempDir(), target)
	if err := copyExecutable(filepath.Join(dir, ".lake", "build", "bin", target), private); err != nil {
		t.Fatalf("copy the built %s: %v", target, err)
	}
	return private
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(filepath.Clean(src))
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(filepath.Clean(dst), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) //nolint:gosec // G302: the copy is an executable the test runs; 0700 is owner-only
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return out.Close()
}
