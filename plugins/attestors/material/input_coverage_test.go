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

package material

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// blindTraceProbe is a trace provider that cannot observe the step's
// inputs: the macOS sandbox-report backend, whose reads never reach
// TraceInputs. Measured 2026-11-08 (lane macfz): every darwin traced
// attestation in 40/40 differential runs carried material treeSize 0.
type blindTraceProbe struct{ inventoryTraceProbe }

func (*blindTraceProbe) TraceObservesInputs() bool { return false }

func workspaceWithFiles(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < n; i++ {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i))), []byte{byte(i)}, 0o600))
	}
	return dir
}

// An auto-mode run whose only trace provider cannot see inputs must walk
// the workspace, never sign an authoritative EMPTY material set.
func TestAutoMaterialsWalkWhenTraceCannotObserveInputs(t *testing.T) {
	dir := workspaceWithFiles(t, 3)
	a := New()
	ctx, err := attestation.NewContext("blind", []attestation.Attestor{a, &blindTraceProbe{}},
		attestation.WithWorkingDir(dir), attestation.WithCaptureMode(attestation.CaptureAuto))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Finalize(ctx))
	require.Equal(t, uint64(3), a.TreeSize, "auto mode with an input-blind tracer must fall back to the walk")
	require.Len(t, a.Materials(), 3)
}

// A tracer that does observe inputs keeps the trace path (no regression for Linux).
func TestAutoMaterialsStayTraceWhenTraceObservesInputs(t *testing.T) {
	dir := workspaceWithFiles(t, 3)
	a := New()
	probe := &inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{
		"/outside/a": {Digest: map[string]string{"sha256": digestOf(t, "x")}},
	}}
	ctx, err := attestation.NewContext("seeing", []attestation.Attestor{a, probe},
		attestation.WithWorkingDir(dir), attestation.WithCaptureMode(attestation.CaptureAuto))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Finalize(ctx))
	require.Equal(t, uint64(1), a.TreeSize)
}

// An explicit --capture-mode trace with an input-blind tracer is refused:
// signing an empty material set as the trace's verdict would be a lie.
func TestExplicitTraceMaterialsRefusedWhenTraceCannotObserveInputs(t *testing.T) {
	a := New()
	ctx, err := attestation.NewContext("blind-explicit", []attestation.Attestor{a, &blindTraceProbe{}},
		attestation.WithWorkingDir(workspaceWithFiles(t, 1)), attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	errs := ctx.CompletedAttestors()
	var matErr error
	for _, c := range errs {
		if c.Attestor == a {
			matErr = c.Error
		}
	}
	require.Error(t, matErr, "explicit trace capture of materials must refuse when the tracer cannot see inputs")
}

// fallibleTraceProbe settles input coverage after the run, as the macOS
// backend does: observes is what it answers once the run is over.
type fallibleTraceProbe struct {
	inventoryTraceProbe
	ran      bool
	observes bool
}

func (p *fallibleTraceProbe) Attest(*attestation.AttestationContext) error { p.ran = true; return nil }
func (p *fallibleTraceProbe) TraceObservesInputs() bool                    { return !p.ran || p.observes }
func (*fallibleTraceProbe) TraceInputsNeedWalkFallback() bool              { return true }

// A run that declared its reads incomplete commits the walk taken BEFORE the
// command, never an empty or partial trace set.
func TestFallibleTraceFallsBackToPreRunWalk(t *testing.T) {
	dir := workspaceWithFiles(t, 3)
	a := New()
	probe := &fallibleTraceProbe{inventoryTraceProbe: inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{
		"/deps/a": {Digest: map[string]string{"sha256": digestOf(t, "a")}},
	}}}
	ctx, err := attestation.NewContext("fallible-lossy", []attestation.Attestor{a, probe},
		attestation.WithWorkingDir(dir), attestation.WithCaptureMode(attestation.CaptureAuto))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Finalize(ctx))
	require.Equal(t, uint64(3), a.TreeSize, "lossy reads: the pre-run walk stands")
	require.NotContains(t, a.Materials(), "/deps/a")
}

// A run whose reads are complete uses them, and the fallback walk is dropped.
func TestFallibleTraceUsesTraceWhenComplete(t *testing.T) {
	dir := workspaceWithFiles(t, 3)
	a := New()
	probe := &fallibleTraceProbe{observes: true, inventoryTraceProbe: inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{
		"/deps/a": {Digest: map[string]string{"sha256": digestOf(t, "a")}},
	}}}
	ctx, err := attestation.NewContext("fallible-complete", []attestation.Attestor{a, probe},
		attestation.WithWorkingDir(dir), attestation.WithCaptureMode(attestation.CaptureAuto))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Finalize(ctx))
	require.Equal(t, uint64(1), a.TreeSize)
	require.Contains(t, a.Materials(), "/deps/a")
}

// An explicit trace request whose run declared incomplete reads gets the
// pre-run walk, labelled walk: the finalize phase only logs errors, so
// refusing here would leave an empty set signed as "read nothing".
func TestFallibleTraceExplicitIncompleteCommitsWalk(t *testing.T) {
	a := New()
	probe := &fallibleTraceProbe{}
	ctx, err := attestation.NewContext("fallible-explicit", []attestation.Attestor{a, probe},
		attestation.WithWorkingDir(workspaceWithFiles(t, 1)), attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.Equal(t, uint64(1), a.TreeSize)
	require.Equal(t, "walk", a.captureMode)
}
