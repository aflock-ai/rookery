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

package lockfiles

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAttest_RefusesLockfileSymlinkOutOfTree: the attestor signs each
// lockfile's full content. A repository that commits go.sum as a symlink to a
// file outside the working tree (a runner credential, /proc/self/environ)
// must not get that file's bytes copied into a signed, often published,
// attestation under the name go.sum. Every search mode refuses it, and
// nothing from the target is recorded.
func TestAttest_RefusesLockfileSymlinkOutOfTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	base := t.TempDir()
	secret := filepath.Join(base, "credentials")
	require.NoError(t, os.WriteFile(secret, []byte("AWS_SECRET_ACCESS_KEY=hunter2"), 0o600))
	ws := filepath.Join(base, "ws")
	require.NoError(t, os.MkdirAll(filepath.Join(ws, "sub"), 0o755))
	require.NoError(t, os.Symlink(secret, filepath.Join(ws, "go.sum")))
	require.NoError(t, os.Symlink(filepath.Join("..", "..", "credentials"), filepath.Join(ws, "sub", "Cargo.lock")))

	for _, sp := range []string{"", "recursive", "sub", filepath.Join(ws, "sub")} {
		ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(ws))
		require.NoError(t, err)
		a := &Attestor{SearchPaths: sp}
		err = a.Attest(ctx)
		require.Error(t, err, "SearchPaths=%q: an out-of-tree symlinked lockfile must fail the attestation", sp)
		for _, lf := range a.Lockfiles {
			assert.False(t, strings.Contains(lf.Content, "hunter2"), "SearchPaths=%q recorded %s from outside the tree", sp, lf.Filename)
		}
	}
}

// TestAttest_FollowsInTreeLockfileSymlink: a symlink that stays inside the
// working tree (a workspace member pointing at the root go.sum) is still
// recorded, with the target's content and digest.
func TestAttest_FollowsInTreeLockfileSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	ws := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(ws, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(ws, "go.sum"), []byte("root-sum"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join("..", "go.sum"), filepath.Join(ws, "sub", "go.sum")))

	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(ws))
	require.NoError(t, err)
	a := &Attestor{SearchPaths: "recursive"}
	require.NoError(t, a.Attest(ctx))
	got := map[string]string{}
	for _, lf := range a.Lockfiles {
		got[lf.Filename] = lf.Content
	}
	assert.Equal(t, map[string]string{"go.sum": "root-sum", filepath.Join("sub", "go.sum"): "root-sum"}, got)
}

// TestAttest_AbsoluteSearchDirInsideTreeUsesTreeBoundary: a search directory
// spelled as an absolute path inside the working tree is bounded by the tree,
// the same as its relative spelling. A sub/go.sum linking to the root go.sum
// is read; a search directory that is itself a symlink to another checkout is
// refused rather than signed as this tree's.
func TestAttest_AbsoluteSearchDirInsideTreeUsesTreeBoundary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	require.NoError(t, os.MkdirAll(filepath.Join(ws, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(ws, "go.sum"), []byte("root-sum"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join("..", "go.sum"), filepath.Join(ws, "sub", "go.sum")))

	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(ws))
	require.NoError(t, err)
	a := &Attestor{SearchPaths: filepath.Join(ws, "sub")}
	require.NoError(t, a.Attest(ctx))
	require.Len(t, a.Lockfiles, 1)
	assert.Equal(t, "root-sum", a.Lockfiles[0].Content)

	other := filepath.Join(base, "other")
	require.NoError(t, os.MkdirAll(other, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(other, "go.sum"), []byte("other-checkout"), 0o600))
	require.NoError(t, os.Symlink(other, filepath.Join(ws, "linked")))

	ctx, err = attestation.NewContext("test", nil, attestation.WithWorkingDir(ws))
	require.NoError(t, err)
	a = &Attestor{SearchPaths: filepath.Join(ws, "linked")}
	require.Error(t, a.Attest(ctx), "a search directory symlinked to another checkout must be refused")
	for _, lf := range a.Lockfiles {
		assert.NotEqual(t, "other-checkout", lf.Content)
	}
}
