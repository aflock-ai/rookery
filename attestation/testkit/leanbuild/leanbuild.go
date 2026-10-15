// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package leanbuild builds a Lean model's executable for a differential test
// and hands the test a private copy of it.
//
// It is the attestation module's twin of cilock/internal/leanbuild, which this
// module cannot import. Both take the same lock file,
// <dir>/.lake/go-test-build.lock, so a build here and a build there exclude
// each other: cijobtoken and gitlabreview build formal/cilock-ci's
// cilock-ci-eval, the same target cilock's tests build, and one ring runs both
// modules' suites at the same time. Unlocked, one build relinks or removes the
// binary while another compiles or executes it: a clang crash, "no such file
// or directory", or "text file busy" (#12822).
//
// Build holds the lock across `lake build` and a copy of the binary into the
// test's temp directory, and returns the copy, so no build can touch what the
// test executes. Only tests may import it. It sits under testkit, not
// internal, so the attestor plugin modules (alps-evidence, slsa and semgrep
// build formal/ci-provenance and formal/semgrep-attestor) take the lock too
// (#12742).
package leanbuild

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// LockName is the lock file under <dir>/.lake. It must equal the name
// cilock/internal/leanbuild uses, or the two modules stop excluding each other.
const LockName = "go-test-build.lock"

// Build runs `lake build target` in dir (the Lean project) and returns a
// private copy of dir/.lake/build/bin/<target> in t.TempDir(). It skips the
// test with skipMsg when lake is not on PATH, and fails it when the build or
// the copy fails.
func Build(t testing.TB, dir, target, skipMsg string) string {
	t.Helper()
	lake, err := exec.LookPath("lake")
	if err != nil {
		t.Skip(skipMsg)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".lake"), 0o750); err != nil {
		t.Fatalf("create %s/.lake: %v", dir, err)
	}
	unlock, err := lockFile(filepath.Join(dir, ".lake", LockName))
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
