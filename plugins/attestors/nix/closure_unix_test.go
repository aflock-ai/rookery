//go:build unix

// jade:ring local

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

package nix

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExecToolThroughAScript(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	dep := f.obj("dep-1", "d")
	rh := f.claimTruth(root)
	dh := f.claimTruth(dep)
	bin := fakeNixStore(t,
		map[string][]string{root: {dep}},
		map[string]string{root: f.hash[root], dep: "sha256:" + dh}, // nix32 for one, hex for the other
	)

	a := New()
	a.storeDir = f.dir
	a.profileFlag = root
	a.getenv = quietEnv(t, nil)
	a.confDir = t.TempDir()
	a.nixStoreBin = func() (string, error) { return bin, nil }
	attest(t, a, t.TempDir())

	require.Empty(t, a.Gaps)
	require.Equal(t, "nix-store (Nix) 2.24.9", a.NixVersion)
	require.Equal(t, bin, a.NixStore.Path)
	raw, _ := os.ReadFile(bin)
	sum := sha256.Sum256(raw)
	require.Equal(t, hex.EncodeToString(sum[:]), a.NixStore.SHA256)
	require.Equal(t, 2, a.ClosureCount)
	require.Zero(t, a.NarHashMismatches)
	byPath := map[string]ClosurePath{}
	for _, e := range a.Closure {
		byPath[e.Path] = e
	}
	require.Equal(t, rh, byPath[root].NarHash)
	require.Equal(t, dh, byPath[dep].NarHashRecomputed)
	require.NotEmpty(t, a.ClosureDigest)

	log, err := os.ReadFile(filepath.Join(filepath.Dir(bin), "argv.log"))
	require.NoError(t, err)
	require.Contains(t, string(log), "--query --requisites "+root)
	require.Contains(t, string(log), "--store local?read-only=true --extra-experimental-features read-only-local-store", "the store is named, read-only, not the daemon")
	require.Contains(t, string(log), "--query --hash "+root+" "+dep)
}

// The binary that answers "what is in the closure" is the
// runner's, found at fixed locations. A nix-store a project's shell put on PATH
// is never run.
func TestNixStoreIsNeverTakenFromPATH(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqs[root] = nil
	f.claimTruth(root)

	plant := t.TempDir()
	marker := filepath.Join(plant, "ran")
	script := "#!/bin/sh\ntouch '" + marker + "'\necho " + root + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(plant, "nix-store"), []byte(script), 0o755))
	require.NoError(t, os.Chmod(filepath.Join(plant, "nix-store"), 0o755))
	t.Setenv("PATH", plant+string(os.PathListSeparator)+os.Getenv("PATH"))

	a := withStore(f, map[string]string{"PATH": plant})
	a.tool = nil
	a.profileFlag = root
	a.binCandidates = []string{filepath.Join(t.TempDir(), "no-such-nix-store")}
	attest(t, a, t.TempDir())

	_, err := os.Stat(marker)
	require.True(t, os.IsNotExist(err), "the planted nix-store was run")
	require.Nil(t, a.NixStore)
	require.Empty(t, a.ClosureDigest)
	require.NotContains(t, a.Subjects(), SubjectClosure)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "no trusted nix-store")
}
