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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =====================================================================
// Workdir under a temp root: 0-products regression
// =====================================================================
//
// Measured 2026-10-13: a traced c-make build in /var/tmp/... signed
// with 0 products / 77 materials; the same build under /home gave
// 302 / 681. /tmp/** and /var/tmp/** are default cache patterns and
// the build's workdir sat inside them. These tests run the real
// trace-mode Attest path with a fake probe. t.TempDir() is under /tmp
// on Linux and under /var/folders ($TMPDIR) on macOS, so the SAME test
// exercises both reported roots depending on the host.

type warnRecorder struct {
	mu    sync.Mutex
	warns []string
}

func (r *warnRecorder) Errorf(string, ...interface{}) {}
func (r *warnRecorder) Error(...interface{})          {}
func (r *warnRecorder) Warnf(format string, args ...interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.warns = append(r.warns, fmt.Sprintf(format, args...))
}
func (r *warnRecorder) Warn(args ...interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.warns = append(r.warns, fmt.Sprint(args...))
}
func (r *warnRecorder) Debugf(string, ...interface{}) {}
func (r *warnRecorder) Debug(...interface{})          {}
func (r *warnRecorder) Infof(string, ...interface{})  {}
func (r *warnRecorder) Info(...interface{})           {}

func (r *warnRecorder) joined() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.warns, "\n")
}

func recordWarnings(t *testing.T) *warnRecorder {
	t.Helper()
	prev := log.GetLogger()
	rec := &warnRecorder{}
	log.SetLogger(rec)
	t.Cleanup(func() { log.SetLogger(prev) })
	return rec
}

func writeTraced(t *testing.T, path, content string) attestation.CaptureEntry {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return attestation.CaptureEntry{Digest: map[string]string{"sha256": sha256Hex(t, content)}}
}

// runTraceAttest drives the product attestor in trace mode against a
// probe that reports `outputs` as the tracee's write set, with the
// default cache patterns AND the env probe on (so $TMPDIR/** is in
// play on macOS exactly as it is for a real cilock run).
func runTraceAttest(t *testing.T, workdir string, outputs map[string]attestation.CaptureEntry) *Attestor {
	t.Helper()
	probe := &inventoryProductProbe{Attestor: New(), outputs: outputs}
	a := New()
	ctx, err := attestation.NewContext("trace", []attestation.Attestor{probe},
		attestation.WithWorkingDir(workdir),
		attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Attest(ctx))
	require.Equal(t, "trace", a.captureMode)
	return a
}

func requireTempRootWorkdir(t *testing.T, workdir string) {
	t.Helper()
	flat, errs := attestation.NewCachePathMatcher(attestation.ResolveCachePatterns(attestation.CachePatternOptions{}))
	require.Empty(t, errs)
	require.True(t, flat.Matches(filepath.Join(workdir, "probe")),
		"test precondition: %s must sit under a default temp-root pattern on this host", workdir)
}

// TestTraceAttest_TempRootWorkdirRecordsProducts: the build's own
// output in a temp-root workdir is a product; its in-tree language
// cache is not; a write to the temp root OUTSIDE the workdir is not.
func TestTraceAttest_TempRootWorkdirRecordsProducts(t *testing.T) {
	rec := recordWarnings(t)
	workdir := t.TempDir()
	requireTempRootWorkdir(t, workdir)
	outside := filepath.Join(filepath.Dir(workdir), "sibling-scratch", "cc1234.s")

	product := filepath.Join(workdir, "out", "app")
	pycache := filepath.Join(workdir, "src", ".mypy_cache", "3.12", "m.json")
	outputs := map[string]attestation.CaptureEntry{
		product: writeTraced(t, product, "ELF"),
		pycache: writeTraced(t, pycache, "pyc"),
		outside: writeTraced(t, outside, "asm"),
	}
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(outside)) })

	a := runTraceAttest(t, workdir, outputs)

	require.Len(t, a.Products(), 1, "products: %v", a.Products())
	assert.Contains(t, a.Products(), product)
	excluded, byPattern := a.CacheExcludedProducts()
	assert.Equal(t, 2, excluded)
	assert.Equal(t, 1, byPattern["**/.mypy_cache/**"], "by pattern: %v", byPattern)
	assert.NotContains(t, rec.joined(), "cache classification", "no warning when products survive")
}

// TestTraceAttest_RelativeWorkdirUnderTempRoot: `--workingdir sub`
// with the process cwd under the temp root. The exemption compares
// absolute trace paths, so the relative workdir must be anchored to
// the cwd before it can exempt anything.
func TestTraceAttest_RelativeWorkdirUnderTempRoot(t *testing.T) {
	recordWarnings(t)
	base := t.TempDir()
	requireTempRootWorkdir(t, base)
	t.Chdir(base)
	product := filepath.Join(base, "sub", "out", "app")
	outputs := map[string]attestation.CaptureEntry{product: writeTraced(t, product, "ELF")}

	a := runTraceAttest(t, "sub", outputs)

	require.Len(t, a.Products(), 1, "products: %v", a.Products())
	assert.Contains(t, a.Products(), product)
}

// TestTraceAttest_WarnsWhenCacheRemovesEveryProduct: every candidate
// classified as cache → loud warning naming the pattern and the flag.
func TestTraceAttest_WarnsWhenCacheRemovesEveryProduct(t *testing.T) {
	rec := recordWarnings(t)
	workdir := t.TempDir()
	pyc1 := filepath.Join(workdir, "a", ".mypy_cache", "m.json")
	pyc2 := filepath.Join(workdir, "b", ".mypy_cache", "n.json")
	gocache := filepath.Join(workdir, ".cache", "go-build", "ab", "cd")
	outputs := map[string]attestation.CaptureEntry{
		pyc1:    writeTraced(t, pyc1, "1"),
		pyc2:    writeTraced(t, pyc2, "2"),
		gocache: writeTraced(t, gocache, "3"),
	}

	a := runTraceAttest(t, workdir, outputs)

	require.Empty(t, a.Products())
	excluded, byPattern := a.CacheExcludedProducts()
	assert.Equal(t, 3, excluded)
	assert.Equal(t, 2, byPattern["**/.mypy_cache/**"])
	assert.Equal(t, 1, byPattern["**/.cache/**"])
	warns := rec.joined()
	assert.Contains(t, warns, "cache classification removed all 3")
	assert.Contains(t, warns, "**/.mypy_cache/** (2)")
	assert.Contains(t, warns, "**/.cache/** (1)")
	assert.Contains(t, warns, "--cache-allow-pattern")
}

// TestTraceAttest_CacheRemovedEveryProductSignal: the coverage gap (#15864)
// reads the same condition the warning does: cache removed candidates and
// none survived. Survivors, an empty write set, and a user glob removing
// everything with no cache exclusion are all false.
func TestTraceAttest_CacheRemovedEveryProductSignal(t *testing.T) {
	recordWarnings(t)
	workdir := t.TempDir()
	pyc := filepath.Join(workdir, "a", ".mypy_cache", "m.json")
	app := filepath.Join(workdir, "out", "app")

	all := runTraceAttest(t, workdir, map[string]attestation.CaptureEntry{pyc: writeTraced(t, pyc, "1")})
	assert.True(t, all.CacheRemovedEveryProduct())

	some := runTraceAttest(t, workdir, map[string]attestation.CaptureEntry{
		pyc: writeTraced(t, pyc, "1"), app: writeTraced(t, app, "ELF"),
	})
	require.NotEmpty(t, some.Products())
	assert.False(t, some.CacheRemovedEveryProduct())

	// A user glob removed the non-cache write: the cache did not empty the set.
	globbed := New(WithExcludeGlob("**/out/**"))
	probe := &inventoryProductProbe{Attestor: New(), outputs: map[string]attestation.CaptureEntry{
		pyc: writeTraced(t, pyc, "1"), app: writeTraced(t, app, "ELF"),
	}}
	gctx, err := attestation.NewContext("trace", []attestation.Attestor{probe},
		attestation.WithWorkingDir(workdir), attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, gctx.RunAttestors())
	require.NoError(t, globbed.Attest(gctx))
	require.Empty(t, globbed.Products())
	excluded, _ := globbed.CacheExcludedProducts()
	require.Equal(t, 1, excluded)
	assert.False(t, globbed.CacheRemovedEveryProduct())

	none := runTraceAttest(t, t.TempDir(), map[string]attestation.CaptureEntry{})
	assert.False(t, none.CacheRemovedEveryProduct())
}

// TestTraceAttest_NoWarningWhenNothingWritten: an empty write set is
// "the command built nothing", not a classification failure.
func TestTraceAttest_NoWarningWhenNothingWritten(t *testing.T) {
	rec := recordWarnings(t)
	a := runTraceAttest(t, t.TempDir(), map[string]attestation.CaptureEntry{})
	require.Empty(t, a.Products())
	excluded, _ := a.CacheExcludedProducts()
	assert.Equal(t, 0, excluded)
	assert.NotContains(t, rec.joined(), "cache classification")
}

// TestTraceAttest_NoWarningWhenGlobDropsNotCache: paths removed by
// the operator's own exclude glob are their intent, not a cache
// misclassification. The warning stays quiet.
func TestTraceAttest_NoWarningWhenGlobDropsNotCache(t *testing.T) {
	rec := recordWarnings(t)
	workdir := t.TempDir()
	path := filepath.Join(workdir, "out", "app")
	outputs := map[string]attestation.CaptureEntry{path: writeTraced(t, path, "ELF")}
	probe := &inventoryProductProbe{Attestor: New(), outputs: outputs}
	a := New(WithExcludeGlob("**/out/**"))
	ctx, err := attestation.NewContext("trace", []attestation.Attestor{probe},
		attestation.WithWorkingDir(workdir),
		attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Attest(ctx))
	require.Empty(t, a.Products())
	excluded, _ := a.CacheExcludedProducts()
	assert.Equal(t, 0, excluded)
	assert.Equal(t, 1, a.DroppedByClassification())
	assert.NotContains(t, rec.joined(), "cache classification")
}

// TestTraceAttest_OperatorAddPatternStillWins: --cache-add-pattern
// covering the workdir is honoured even though the workdir is under a
// temp root. The warning then fires, naming the operator's pattern.
func TestTraceAttest_OperatorAddPatternStillWins(t *testing.T) {
	rec := recordWarnings(t)
	workdir := t.TempDir()
	path := filepath.Join(workdir, "out", "app")
	outputs := map[string]attestation.CaptureEntry{path: writeTraced(t, path, "ELF")}
	probe := &inventoryProductProbe{Attestor: New(), outputs: outputs}
	a := New()
	pattern := workdir + "/**"
	ctx, err := attestation.NewContext("trace", []attestation.Attestor{probe},
		attestation.WithWorkingDir(workdir),
		attestation.WithCaptureMode(attestation.CaptureTrace),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{Add: []string{pattern}}))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Attest(ctx))
	require.Empty(t, a.Products())
	excluded, byPattern := a.CacheExcludedProducts()
	assert.Equal(t, 1, excluded)
	assert.Equal(t, 1, byPattern[pattern])
	assert.Contains(t, rec.joined(), pattern+" (1)")
}

// TestTraceAttest_WorkdirUnderToolCacheNamedDir is #15834: a Go module
// checked out at <base>/go-build-1/mod signed 0 products, because the
// default **/go-build*/** matched the go-build-1 segment ABOVE the
// workdir. The build's output is a product; Go's link scratch
// (<base>/go-build123/b001/exe/a.out, outside the workdir) and a real
// in-tree cache are still cache.
func TestTraceAttest_WorkdirUnderToolCacheNamedDir(t *testing.T) {
	rec := recordWarnings(t)
	for _, parent := range []string{"go-build-1", ".cache", "__pycache__", "cmake-build-release"} {
		t.Run(parent, func(t *testing.T) {
			base := t.TempDir()
			workdir := filepath.Join(base, parent, "mod")
			require.NoError(t, os.MkdirAll(workdir, 0o755))

			product := filepath.Join(workdir, "app")
			linkScratch := filepath.Join(base, "go-build123", "b001", "exe", "a.out")
			inTree := filepath.Join(workdir, "pkg", "__pycache__", "m.cpython-312.pyc")
			outputs := map[string]attestation.CaptureEntry{
				product:     writeTraced(t, product, "ELF"),
				linkScratch: writeTraced(t, linkScratch, "ELF-tmp"),
				inTree:      writeTraced(t, inTree, "pyc"),
			}

			a := runTraceAttest(t, workdir, outputs)

			require.Len(t, a.Products(), 1, "products: %v", a.Products())
			assert.Contains(t, a.Products(), product)
			excluded, _ := a.CacheExcludedProducts()
			assert.Equal(t, 2, excluded)
		})
	}
	assert.NotContains(t, rec.joined(), "cache classification removed all")
}
