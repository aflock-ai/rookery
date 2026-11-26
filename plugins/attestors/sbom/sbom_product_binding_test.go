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

package sbom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSBOM_ProductChangedAfterProductAttestorIsRefused: the sbom attestor
// signs the document it reads now under the file:<path> subject, whose
// digest is the one the product attestor recorded earlier. It never compared
// the two, so an SBOM rewritten in between (a background process the step
// left running) was signed as the content of a file whose digest says
// otherwise: a verifier that checks the digest sees the original product, a
// policy that reads the predicate sees the rewrite. The attestor must refuse
// bytes that no longer match the recorded product digest.
func TestSBOM_ProductChangedAfterProductAttestorIsRefused(t *testing.T) {
	orig, err := os.ReadFile(filepath.Join("boms", "cyclonedx-json", "alpine.cyclonedx.json"))
	require.NoError(t, err)
	dir := t.TempDir()
	target := filepath.Join(dir, "bom.cdx.json")
	require.NoError(t, os.WriteFile(target, orig, 0o600))

	ctx, err := attestation.NewContext("sbom-binding", []attestation.Attestor{product.New()},
		attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.Contains(t, ctx.Products(), "bom.cdx.json")

	rewritten := bytes.Replace(orig, []byte(`"name":"alpine"`), []byte(`"name":"rewritten"`), 1)
	require.NotEqual(t, orig, rewritten)
	require.NoError(t, os.WriteFile(target, rewritten, 0o600))

	a := NewSBOMAttestor()
	require.ErrorContains(t, a.Attest(ctx), "product bom.cdx.json changed", "an SBOM whose bytes no longer match the product digest must be refused")
	doc, _ := a.SBOMDocument.(json.RawMessage)
	assert.NotEqual(t, string(rewritten), string(doc), "the rewritten document must not be signed")
}

// TestSBOM_ChangedUnrelatedJSONProductDoesNotFailTheRun: the digest check
// applies to the document the attestor signs. A JSON product that is not an
// SBOM (a log a background process keeps writing) and sorts before the SBOM
// must not fail the run when it changes.
func TestSBOM_ChangedUnrelatedJSONProductDoesNotFailTheRun(t *testing.T) {
	orig, err := os.ReadFile(filepath.Join("boms", "cyclonedx-json", "alpine.cyclonedx.json"))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bom.cdx.json"), orig, 0o600))
	logPath := filepath.Join(dir, "a-log.json")
	require.NoError(t, os.WriteFile(logPath, []byte(`{"line":1}`), 0o600))

	ctx, err := attestation.NewContext("sbom-binding", []attestation.Attestor{product.New()},
		attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, os.WriteFile(logPath, []byte(`{"line":2}`), 0o600))

	a := NewSBOMAttestor()
	require.NoError(t, a.Attest(ctx))
	assert.Contains(t, a.Subjects(), "file:bom.cdx.json")
}
