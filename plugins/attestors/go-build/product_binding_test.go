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

package gobuild

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// productsRecorded runs only the product attestor over dir and returns the
// context, so a test can change the tree before go-build reads it.
func productsRecorded(t *testing.T, dir string) *attestation.AttestationContext {
	t.Helper()
	ctx, err := attestation.NewContext("go-build-binding",
		[]attestation.Attestor{product.New()},
		attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	return ctx
}

// TestAttest_UnreadableGoBinaryIsNotSignedAsNonGo: a product go-build cannot
// open was listed in SkippedNonGo and the attestation succeeded, a signed
// claim that the binary is not Go when nothing was read. An open failure must
// fail the attestation instead.
func TestAttest_UnreadableGoBinaryIsNotSignedAsNonGo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a unix file permission")
	}
	dir := t.TempDir()
	bin := buildHelloBinary(t, dir, "hello")
	ctx := productsRecorded(t, dir)
	require.NoError(t, os.Chmod(bin, 0o000))
	t.Cleanup(func() { _ = os.Chmod(bin, 0o700) })
	if f, err := os.Open(bin); err == nil { //nolint:gosec // test-only path
		_ = f.Close()
		t.Skip("the test user can read a mode-000 file, so it cannot be made unreadable")
	}

	a := New()
	err := a.Attest(ctx)
	require.Error(t, err, "an unreadable product must not pass as a non-Go file")
	assert.NotContains(t, a.SkippedNonGo, "hello")
}

// TestAttest_BinaryChangedSinceProductIsRefused: the product attestor signed
// the binary's digest; go-build then read the file again, twice (once for
// BuildInfo, once for the binary: subject), and compared neither with it. A
// binary rewritten in between got BuildInfo and a binary: digest that
// describe a file the product subject does not. go-build must refuse a
// product whose bytes no longer match the recorded digest.
func TestAttest_BinaryChangedSinceProductIsRefused(t *testing.T) {
	dir := t.TempDir()
	bin := buildHelloBinary(t, dir, "hello")
	ctx := productsRecorded(t, dir)
	f, err := os.OpenFile(bin, os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // test-only path
	require.NoError(t, err)
	_, err = f.Write([]byte("appended after the product digest"))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	a := New()
	require.Error(t, a.Attest(ctx), "a binary that changed since the product digest must be refused")
	assert.NotContains(t, a.Subjects(), "binary:hello")
}

// TestAttest_TruncatedGoBinaryIsNotSkippedAsNonGo: a Go binary truncated
// after the product attestor recorded it no longer parses as Go. It must be
// refused as changed, never listed in SkippedNonGo, which would sign a claim
// that the recorded binary is not Go.
func TestAttest_TruncatedGoBinaryIsNotSkippedAsNonGo(t *testing.T) {
	dir := t.TempDir()
	bin := buildHelloBinary(t, dir, "hello")
	ctx := productsRecorded(t, dir)
	require.NoError(t, os.Truncate(bin, 16))

	a := New()
	require.Error(t, a.Attest(ctx), "a truncated recorded binary must be refused, not skipped")
	assert.NotContains(t, a.SkippedNonGo, "hello")
}

// TestAttest_RecordedStaleSidecarDoesNotFailTheBuild: a stale
// <binary>.gobuild.json restored from a cache is itself a recorded product.
// The attestor must verify it before writing the new sidecar over it, not
// overwrite it first and then refuse it as changed.
func TestAttest_RecordedStaleSidecarDoesNotFailTheBuild(t *testing.T) {
	dir := t.TempDir()
	buildHelloBinary(t, dir, "hello")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hello"+SidecarExt), []byte(`{"goVersion":"stale"}`), 0o600))
	ctx := productsRecorded(t, dir)
	require.Contains(t, ctx.Products(), "hello"+SidecarExt)

	a := New()
	require.NoError(t, a.Attest(ctx))
	require.Len(t, a.Binaries, 1)
	assert.Contains(t, a.SkippedNonGo, "hello"+SidecarExt)
	assert.Contains(t, a.Subjects(), "go-build-sidecar:hello")
}

type failingReaderAt struct{}

func (failingReaderAt) ReadAt([]byte, int64) (int, error) { return 0, errors.New("input/output error") }

// TestParseBuildInfo_ReadErrorIsNotNonGo: a read failure of the snapshot is
// returned as an error, never folded into errNotGo (which would sign the
// product as "not a Go binary").
func TestParseBuildInfo_ReadErrorIsNotNonGo(t *testing.T) {
	_, err := parseBuildInfo(failingReaderAt{})
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNotGo)
	assert.ErrorContains(t, err, "input/output error")
}
