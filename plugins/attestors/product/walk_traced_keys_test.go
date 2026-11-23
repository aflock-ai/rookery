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

// jade:ring local

package product

import (
	"crypto"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/file"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// judge#17125 item 1. The walk filtered by a trace looks each walked file up
// by its path relative to the working directory (file.go shouldRecord), but
// collectTracedFileSet keys the set by the trace's paths, which are absolute
// for opens and writes. The two never matched, so a walk filtered by a trace
// dropped every product, the ones the trace saw included.
func TestWalkFilteredByTraceKeepsTheFilesTheTraceSaw(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"seen.bin", "unseen.bin"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600))
	}

	set, anchored := workdirRelativeTraceSet(map[string]bool{
		filepath.Join(dir, "seen.bin"):            true,
		filepath.Join(t.TempDir(), "outside.bin"): true,
	}, dir)
	require.True(t, anchored)

	got, err := file.RecordArtifacts(dir, nil, []cryptoutil.DigestValue{{Hash: crypto.SHA256}},
		map[string]struct{}{}, true, set, nil, nil, nil)
	require.NoError(t, err)
	require.Contains(t, got, "seen.bin", "a file the trace opened by absolute path must survive the filter")
	require.NotContains(t, got, "unseen.bin", "a file the trace never saw must still be filtered out")
	require.Len(t, got, 1)
}

// A relative trace path is relative to whatever directory the tracee was in
// (a build in <workdir>/stage renaming to ../bundle), which the trace does
// not record. The filter cannot place it, so the caller refuses the walk.
func TestWorkdirRelativeTraceSetRefusesRelativePaths(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"bundle", filepath.Join("..", "bundle"), filepath.Join("sub", "out")} {
		_, anchored := workdirRelativeTraceSet(map[string]bool{filepath.Join(dir, "seen.bin"): true, p: true}, dir)
		require.False(t, anchored, "relative trace path %q must not be placed", p)
	}
}

// The trace records the kernel's view of a path, so under a symlinked
// working directory (macOS /var -> /private/var) it names the resolved path.
func TestWorkdirRelativeTraceSetMatchesTheResolvedWorkdir(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(real, link))
	resolved, err := filepath.EvalSymlinks(real)
	require.NoError(t, err)

	set, anchored := workdirRelativeTraceSet(map[string]bool{filepath.Join(resolved, "seen.bin"): true}, link)
	require.True(t, anchored)
	require.True(t, set["seen.bin"], "got %v", set)
}

// A relative --workingdir is resolved before matching, so absolute trace
// paths under it still match.
func TestWorkdirRelativeTraceSetResolvesARelativeWorkdir(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(base, "build"), 0o700))
	t.Chdir(base)
	resolved, err := filepath.EvalSymlinks(filepath.Join(base, "build"))
	require.NoError(t, err)

	set, anchored := workdirRelativeTraceSet(map[string]bool{filepath.Join(resolved, "out.bin"): true}, "build")
	require.True(t, anchored)
	require.True(t, set["out.bin"], "got %v", set)
}

// A path that only looks like it is inside the working directory is not.
func TestWorkdirRelativeTraceSetDropsEscapes(t *testing.T) {
	dir := t.TempDir()
	set, anchored := workdirRelativeTraceSet(map[string]bool{
		filepath.Join(dir, "..", "outside.bin"):                              true,
		filepath.Join(filepath.Dir(dir), filepath.Base(dir)+"-sibling", "x"): true,
	}, dir)
	require.True(t, anchored)
	require.Empty(t, set)
}

// imaProbe makes the capture mode resolve to ima, the one mode whose product
// walk is filtered by a traced command-run's file set.
type imaProbe struct{}

func (*imaProbe) Name() string                                      { return "ima-test" }
func (*imaProbe) Type() string                                      { return "test/ima" }
func (*imaProbe) RunType() attestation.RunType                      { return attestation.ExecuteRunType }
func (*imaProbe) Schema() *jsonschema.Schema                        { return nil }
func (*imaProbe) Attest(*attestation.AttestationContext) error      { return nil }
func (*imaProbe) CanProvide(mode attestation.CaptureMode) bool      { return mode == attestation.CaptureIMA }
func (*imaProbe) TraceInputs() map[string]attestation.CaptureEntry  { return nil }
func (*imaProbe) TraceOutputs() map[string]attestation.CaptureEntry { return nil }

// attestFilteredWalk runs the product attestor over a directory holding
// `out` (the trace wrote it) and `other` (nothing in the trace names it),
// after a traced command-run whose writes are traced.
func attestFilteredWalk(t *testing.T, traced func(dir string) []string) (*Attestor, error) {
	return attestTracedWalk(t, attestation.CaptureIMA, traced)
}

func attestTracedWalk(t *testing.T, mode attestation.CaptureMode, traced func(dir string) []string) (*Attestor, error) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"out", "other"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600))
	}
	cmd := commandrun.New(commandrun.WithTracing(true))
	paths := traced(dir)
	writes := make([]commandrun.FileWrite, 0, len(paths))
	for _, p := range paths {
		writes = append(writes, commandrun.FileWrite{Path: p})
	}
	cmd.Processes = []commandrun.ProcessInfo{{FileOps: &commandrun.FileActivity{Writes: writes}}}
	ctx, err := attestation.NewContext("test", []attestation.Attestor{cmd, &imaProbe{}},
		attestation.WithWorkingDir(dir),
		attestation.WithCaptureMode(mode),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
	)
	require.NoError(t, err)
	_ = ctx.RunAttestors()
	prod := New()
	return prod, prod.Attest(ctx)
}

func TestAttest_FilteredWalkKeepsTheTracedProductOnly(t *testing.T) {
	prod, err := attestFilteredWalk(t, func(dir string) []string { return []string{filepath.Join(dir, "out")} })
	require.NoError(t, err)
	require.True(t, productKeyEndingIn(prod.Products(), "out"), "got %v", productKeys(prod.Products()))
	require.False(t, productKeyEndingIn(prod.Products(), "other"), "got %v", productKeys(prod.Products()))
}

func TestAttest_FilteredWalkRefusesARelativeTracePath(t *testing.T) {
	_, err := attestFilteredWalk(t, func(dir string) []string {
		return []string{filepath.Join(dir, "out"), filepath.Join("..", "bundle")}
	})
	require.ErrorContains(t, err, "relative to a directory it did not record")
}

// An explicit --capture-mode walk ignores the trace, so a trace path the
// filter could not place must not stop it.
func TestAttest_ExplicitWalkIgnoresAnUnplaceableTracePath(t *testing.T) {
	prod, err := attestTracedWalk(t, attestation.CaptureWalk, func(dir string) []string {
		return []string{filepath.Join(dir, "out"), filepath.Join("..", "bundle")}
	})
	require.NoError(t, err)
	require.True(t, productKeyEndingIn(prod.Products(), "out"), "got %v", productKeys(prod.Products()))
	require.True(t, productKeyEndingIn(prod.Products(), "other"), "got %v", productKeys(prod.Products()))
}
