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

package product

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/require"
)

// judge#16910. The release sign step runs `cilock run --trace --capture-mode
// walk` so its products are the files in its isolated working directory. On
// the linux leg cosign wrote <bin>.cosign.bundle there, but the eBPF trace
// recorded no write of it (envelope 1907c7d5…: cosign's writes listed only
// its TUF cache), and walk mode kept only the files the trace saw. The sign
// collection carried an empty product tree. An explicit --capture-mode walk
// walks the directory; the trace is still recorded by command-run, but it no
// longer decides which written files are products.

// attestWalk runs the product attestor over a working directory holding one
// file, `out`, after a traced command-run whose trace never mentions it.
func attestWalk(t *testing.T, mode attestation.CaptureMode) *Attestor {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "out"), []byte("written by an untraced write"), 0o600))

	cmd := commandrun.New(commandrun.WithTracing(true))
	cmd.Processes = []commandrun.ProcessInfo{{
		OpenedFiles: map[string]cryptoutil.DigestSet{"/root/.sigstore/root.json": nil},
	}}
	ctx, err := attestation.NewContext("test", []attestation.Attestor{cmd},
		attestation.WithWorkingDir(dir),
		attestation.WithCaptureMode(mode),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
	)
	require.NoError(t, err)
	_ = ctx.RunAttestors()

	prod := New()
	require.NoError(t, prod.Attest(ctx))
	return prod
}

func TestAttest_ExplicitWalkRecordsAFileTheTraceMissed(t *testing.T) {
	prod := attestWalk(t, attestation.CaptureWalk)
	require.True(t, productKeyEndingIn(prod.Products(), "out"),
		"--capture-mode walk must record every new file in the working directory, not only those the trace saw; got %v", productKeys(prod.Products()))
}
