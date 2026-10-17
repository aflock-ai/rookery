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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	unlock, err := Lock(dir)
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

// Lock takes the build lock of the Lean project at dir and of every project
// it requires by path, and returns the release of all of them.
//
// Lake builds a path dependency inside that dependency's own .lake, so a
// build of one project rewrites the build output of every project it
// requires. A lock on dir alone let two builds of different projects that
// share a dependency (formal/pushgate-ux requires formal/pushgate-admission)
// rewrite the same .lake at once, and lake then reported its own output
// missing. dir's lake-manifest.json lists every path dependency, transitive
// ones included, relative to dir; a project that requires nothing may have
// no manifest and locks itself alone. A manifest that cannot be read is an
// error, never "no dependencies".
//
// The locks are taken in path order, so two callers whose sets overlap wait
// for each other instead of deadlocking.
func Lock(dir string) (func(), error) {
	dirs, err := lockSet(dir)
	if err != nil {
		return nil, err
	}
	var held []func()
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			held[i]()
		}
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(d, ".lake"), 0o750); err != nil {
			release()
			return nil, fmt.Errorf("create %s/.lake: %w", d, err)
		}
		unlock, err := lockFile(filepath.Join(d, ".lake", LockName))
		if err != nil {
			release()
			return nil, fmt.Errorf("lock %s/.lake: %w", d, err)
		}
		held = append(held, unlock)
	}
	return release, nil
}

// lockSet is dir and every path package in its lake-manifest.json, as
// absolute paths, without duplicates, in order.
func lockSet(dir string) ([]string, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{root: true}
	raw, err := os.ReadFile(filepath.Join(root, "lake-manifest.json"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("read %s/lake-manifest.json: %w", root, err)
	default:
		var manifest struct {
			Packages []struct {
				Type string `json:"type"`
				Dir  string `json:"dir"`
			} `json:"packages"`
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return nil, fmt.Errorf("parse %s/lake-manifest.json: %w", root, err)
		}
		for _, p := range manifest.Packages {
			if p.Type != "path" {
				continue
			}
			if p.Dir == "" {
				return nil, fmt.Errorf("%s/lake-manifest.json: a path package has no dir", root)
			}
			set[filepath.Join(root, filepath.FromSlash(p.Dir))] = true
		}
	}
	dirs := make([]string, 0, len(set))
	for d := range set {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return dirs, nil
}
