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
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A glob written relative to the working directory ("target/*.jar", the form
// walk mode matches and cilock-action passes through as typed) selects the
// same files when the products come from the trace, whose paths are
// absolute. Measured on a traced Maven build: with the glob set, 0 products.

func runTraceAttestWith(t *testing.T, workdir string, outputs map[string]attestation.CaptureEntry, opts ...Option) *Attestor {
	t.Helper()
	probe := &inventoryProductProbe{Attestor: New(), outputs: outputs}
	a := New(opts...)
	ctx, err := attestation.NewContext("trace", []attestation.Attestor{probe},
		attestation.WithWorkingDir(workdir),
		attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Attest(ctx))
	require.Equal(t, "trace", a.captureMode)
	return a
}

// mavenTraceOutputs is the shape of a traced `mvn install`: the jar and class
// files in the workdir's target/, and the installed copy in ~/.m2, outside it.
func mavenTraceOutputs(t *testing.T, workdir string) (jar, class, installed string, outputs map[string]attestation.CaptureEntry) {
	t.Helper()
	jar = filepath.Join(workdir, "target", "worker-1.0.0.jar")
	class = filepath.Join(workdir, "target", "classes", "Worker.class")
	installed = filepath.Join(filepath.Dir(workdir), "m2", "repository", "worker-1.0.0.jar.lastUpdated")
	outputs = map[string]attestation.CaptureEntry{
		jar:       writeTraced(t, jar, "PK-jar"),
		class:     writeTraced(t, class, "cafebabe"),
		installed: writeTraced(t, installed, "m2"),
	}
	return jar, class, installed, outputs
}

// leafPaths is the set of paths the signed tree carries. The product map is
// not enough: the tree build filters it again, and that filter dropped every
// traced product a relative glob had admitted.
func leafPaths(a *Attestor) []string {
	paths := make([]string, 0, len(a.leaves))
	for _, l := range a.leaves {
		paths = append(paths, l.Path)
	}
	return paths
}

func TestTraceAttest_RelativeIncludeGlobSelectsTracedProducts(t *testing.T) {
	recordWarnings(t)
	workdir := t.TempDir()
	jar, _, _, outputs := mavenTraceOutputs(t, workdir)

	a := runTraceAttestWith(t, workdir, outputs,
		WithIncludeGlob("target/*.jar"), WithIncludeGlobUserIntent(true))

	require.Len(t, a.Products(), 1, "products: %v", a.Products())
	assert.Contains(t, a.Products(), jar)
	assert.EqualValues(t, 1, a.TreeSize)
	assert.Equal(t, []string{jar}, leafPaths(a))
}

func TestTraceAttest_RelativeExcludeGlobDropsTracedProducts(t *testing.T) {
	recordWarnings(t)
	workdir := t.TempDir()
	jar, class, _, outputs := mavenTraceOutputs(t, workdir)

	a := runTraceAttestWith(t, workdir, outputs, WithExcludeGlob("target/classes/**"))

	assert.Contains(t, a.Products(), jar)
	assert.NotContains(t, a.Products(), class)
	assert.Contains(t, leafPaths(a), jar)
	assert.NotContains(t, leafPaths(a), class)
}

// The absolute form that already worked keeps working.
func TestTraceAttest_AbsoluteIncludeGlobStillSelects(t *testing.T) {
	recordWarnings(t)
	workdir := t.TempDir()
	jar, _, _, outputs := mavenTraceOutputs(t, workdir)

	a := runTraceAttestWith(t, workdir, outputs,
		WithIncludeGlob(filepath.Join(workdir, "target", "*.jar")), WithIncludeGlobUserIntent(true))

	require.Len(t, a.Products(), 1, "products: %v", a.Products())
	assert.Contains(t, a.Products(), jar)
	assert.Equal(t, []string{jar}, leafPaths(a))
}

// A relative glob names paths inside the workdir only: a file outside it whose
// path happens to end in target/<x>.jar is not selected.
func TestTraceAttest_RelativeGlobDoesNotReachOutsideWorkdir(t *testing.T) {
	recordWarnings(t)
	base := t.TempDir()
	workdir := filepath.Join(base, "src")
	inside := filepath.Join(workdir, "target", "app.jar")
	outside := filepath.Join(base, "target", "evil.jar")
	outputs := map[string]attestation.CaptureEntry{
		inside:  writeTraced(t, inside, "in"),
		outside: writeTraced(t, outside, "out"),
	}

	a := runTraceAttestWith(t, workdir, outputs,
		WithIncludeGlob("target/*.jar"), WithIncludeGlobUserIntent(true))

	assert.Contains(t, a.Products(), inside)
	assert.NotContains(t, a.Products(), outside)
	assert.Equal(t, []string{inside}, leafPaths(a))
}

func TestWorkdirRelative(t *testing.T) {
	for name, tc := range map[string]struct {
		resolved, workdir, abs, want string
	}{
		"inside":                {"/w/target/a.jar", "/w", "/w", "target/a.jar"},
		"inside, relative wd":   {"sub/target/a.jar", "sub", "/base/sub", "target/a.jar"},
		"absolute, relative wd": {"/base/sub/target/a.jar", "sub", "/base/sub", "target/a.jar"},
		"the workdir itself":    {"/w", "/w", "/w", ""},
		"outside":               {"/home/u/.m2/a.jar", "/w", "/w", ""},
		"sibling prefix":        {"/w2/a.jar", "/w", "/w", ""},
		"no workdir":            {"/w/a.jar", "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, workdirRelative(tc.resolved, tc.workdir, tc.abs))
		})
	}
}
