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

// Package producttest builds attestation contexts whose products are real
// files keyed the way the product attestor keys them, for testing the
// attestors that read products.
//
// It is a separate package from testkit on purpose: testkit pulls YAML, JSON
// Schema and AWS SDK modules, and an attestor module importing it would need
// their go.sum entries just to build a context.
package producttest

import (
	"crypto"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
)

// Context writes files into a fresh temp dir and returns a context whose
// WorkingDir is that dir and whose products are those files under their
// working-dir-relative names, all with the given MIME type and sha256
// digests (the context's only hash).
//
// The temp dir is never the test process's cwd, and cilock never chdirs into
// --workingdir, so an attestor that opens a bare product key instead of
// joining ctx.WorkingDir() finds nothing here, exactly as it would under
// `cilock run -d <dir>`.
func Context(t testing.TB, mime string, files map[string][]byte) *attestation.AttestationContext {
	t.Helper()
	dir := t.TempDir()
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	products := make(map[string]attestation.Product, len(files))
	for name, body := range files {
		full := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("producttest: %v", err)
		}
		if err := os.WriteFile(full, body, 0o600); err != nil {
			t.Fatalf("producttest: %v", err)
		}
		ds, err := cryptoutil.CalculateDigestSetFromFile(full, hashes)
		if err != nil {
			t.Fatalf("producttest: %v", err)
		}
		products[name] = attestation.Product{MimeType: mime, Digest: ds}
	}
	ctx, err := attestation.NewContext("producttest", []attestation.Attestor{&producer{products: products}},
		attestation.WithWorkingDir(dir), attestation.WithHashes(hashes))
	if err != nil {
		t.Fatalf("producttest: %v", err)
	}
	if err := ctx.RunAttestors(); err != nil {
		t.Fatalf("producttest: %v", err)
	}
	return ctx
}

// producer is a ProductRunType attestor that reports a fixed product set.
type producer struct {
	products map[string]attestation.Product
}

func (p *producer) Name() string                                   { return "producttest-producer" }
func (p *producer) Type() string                                   { return "https://aflock.ai/producttest/producer/v0.1" }
func (p *producer) RunType() attestation.RunType                   { return attestation.ProductRunType }
func (p *producer) Attest(_ *attestation.AttestationContext) error { return nil }
func (p *producer) Schema() *jsonschema.Schema                     { return nil }
func (p *producer) Products() map[string]attestation.Product       { return p.products }
