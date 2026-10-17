// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build unix

package leanbuild

import (
	"os"
	"path/filepath"
	"testing"
)

// writeProject makes a Lean project directory whose lake-manifest.json
// requires each of deps by path, as lake records them (relative to dir).
func writeProject(t *testing.T, dir string, deps ...string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := `{"version": "1.2.0", "packagesDir": ".lake/packages", "packages": [`
	list := ""
	for i, d := range deps {
		if i > 0 {
			manifest += ","
			list += "\n"
		}
		manifest += `{"type": "path", "name": "dep", "inherited": false, "dir": "` + d + `", "configFile": "lakefile.toml"}`
		list += d
	}
	manifest += `], "name": "p", "lakeDir": ".lake"}`
	if err := os.WriteFile(filepath.Join(dir, "lake-manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// What the fake lake below reads to know which projects it rebuilds.
	if err := os.WriteFile(filepath.Join(dir, "deps"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestBuildsSharingADependencySerialize: lake builds a path dependency inside
// that dependency's own .lake, so building a project also rebuilds every
// project it requires. A lock on the project directory alone let a build of
// pushgate-ux or slsa-tracks rewrite formal/pushgate-admission/.lake while
// the edge's differential test built pushgate-admission itself; lake then
// reported its own output missing ("PushgateAdmission/AsBuilt.olean: no such
// file", merge-queue run 38953260034). The fake lake here refuses to start
// when another build holds any project it would touch. The callers race
// across separate processes in the ring; in one process flock excludes two
// opens of the file the same way, so goroutines stand in for them.
func TestBuildsSharingADependencySerialize(t *testing.T) {
	bin := t.TempDir()
	script := `#!/bin/sh
for d in . $(cat deps); do
  mkdir -p "$d/.lake"
  mkdir "$d/.lake/building" || { echo "another lake build is rebuilding $d" >&2; exit 3; }
done
sleep 0.1
mkdir -p .lake/build/bin
printf '#!/bin/sh\necho built\n' > .lake/build/bin/"$2"
chmod +x .lake/build/bin/"$2"
for d in . $(cat deps); do rmdir "$d/.lake/building"; done
`
	if err := os.WriteFile(filepath.Join(bin, "lake"), []byte(script), 0o755); err != nil { //nolint:gosec // G306: the fake lake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := t.TempDir()
	core := filepath.Join(root, "core")
	admission := filepath.Join(root, "admission")
	ux := filepath.Join(root, "ux")
	writeProject(t, core)
	writeProject(t, admission, "../core")
	// A transitive dependency is listed the way lake lists it: through the
	// project that brought it in.
	writeProject(t, ux, "../admission", "../admission/../core")

	t.Run("callers", func(t *testing.T) {
		for range 3 {
			for _, dir := range []string{core, admission, ux} {
				t.Run(filepath.Base(dir), func(t *testing.T) {
					t.Parallel()
					Build(t, dir, "eval", "no lake")
				})
			}
		}
	})
}

// TestLockRefusesAManifestItCannotRead: an unreadable manifest is not "no
// dependencies". Building on would lock the project alone and reopen the race.
func TestLockRefusesAManifestItCannotRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lake-manifest.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if unlock, err := Lock(dir); err == nil {
		unlock()
		t.Fatal("a malformed lake-manifest.json was read as a project with no dependencies")
	}
}

// TestLockOfAProjectWithoutAManifestLocksItAlone: a project that requires
// nothing may have no manifest at all; it still takes its own lock.
func TestLockOfAProjectWithoutAManifestLocksItAlone(t *testing.T) {
	dir := t.TempDir()
	unlock, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := os.Stat(filepath.Join(dir, ".lake", LockName)); err != nil {
		t.Fatalf("the project's own lock file was not taken: %v", err)
	}
}
