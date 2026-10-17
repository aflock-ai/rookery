// jade:ring local

// Copyright 2026 The Witness Contributors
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

package oci

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests pin docs/design/planned/image-manifest-subject.md: a product file whose
// bytes are a registry image manifest (or index) makes the image's digest a
// lookup-only subject of the oci attestation, and nothing else.

// ecrManifest is the shape `jade pin-image-manifest` writes: the registry's
// manifest bytes verbatim. Its sha256 is the image digest a deploy reports.
const ecrManifest = `{
  "schemaVersion": 2,
  "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
  "config": {
    "mediaType": "application/vnd.docker.container.image.v1+json",
    "size": 7023,
    "digest": "sha256:b5b2b2c507a0944348e0303114d8d93aaaa081732b86451d9bce1f432a537bc7"
  },
  "layers": [
    {
      "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
      "size": 32654,
      "digest": "sha256:e692418e4cbaf90ca69d05a66403747baa33ee08806650b51fab815ad7fc331f"
    }
  ]
}`

const ociIndex = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","size":1,"digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","platform":{"architecture":"amd64","os":"linux"}}]}`

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fileProducer registers files as products the way the product attestor
// does: each recorded digest is the sha256 of the bytes on disk, unless the
// test overrides it to simulate a file changed after it was measured.
type fileProducer struct {
	products map[string]attestation.Product
}

func (p *fileProducer) Name() string                                   { return "file-producer" }
func (p *fileProducer) Type() string                                   { return "file-producer" }
func (p *fileProducer) RunType() attestation.RunType                   { return attestation.ProductRunType }
func (p *fileProducer) Attest(_ *attestation.AttestationContext) error { return nil }
func (p *fileProducer) Schema() *jsonschema.Schema                     { return nil }
func (p *fileProducer) Products() map[string]attestation.Product       { return p.products }

func writeProduct(t *testing.T, dir, name string, body []byte) (string, attestation.Product) {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return name, attestation.Product{
		MimeType: "application/json",
		Digest:   cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: sha256Hex(body)},
	}
}

func runWithProducts(t *testing.T, dir string, products map[string]attestation.Product) *attestation.AttestationContext {
	t.Helper()
	ctx, err := attestation.NewContext("test", []attestation.Attestor{&fileProducer{products: products}}, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	_ = ctx.RunAttestors()
	return ctx
}

func manifestSubjectKey(digest string) string { return "imagemanifest:sha256:" + digest }

func TestImageManifest_PinnedManifestBecomesSubject(t *testing.T) {
	dir := t.TempDir()
	name, prod := writeProduct(t, dir, "manifest.json", []byte(ecrManifest))
	ctx := runWithProducts(t, dir, map[string]attestation.Product{name: prod})

	a := New()
	require.NoError(t, a.Attest(ctx), "a pinned manifest and no tarball is a complete attestation")

	digest := sha256Hex([]byte(ecrManifest))
	subj := a.Subjects()
	require.Contains(t, subj, manifestSubjectKey(digest))
	assert.Equal(t, ociSha256Set(digest), subj[manifestSubjectKey(digest)])

	require.Len(t, a.ImageManifests, 1)
	got := a.ImageManifests[0]
	assert.Equal(t, "manifest.json", got.Path)
	assert.Equal(t, "application/vnd.docker.distribution.manifest.v2+json", got.MediaType)
	assert.Equal(t, []byte(ecrManifest), got.Bytes, "the manifest is recorded verbatim")
	assert.Equal(t, ociSha256Set(digest), got.Digest)
	assert.Zero(t, a.ImageManifestsTruncated)
}

func TestImageManifest_IndexBecomesSubject(t *testing.T) {
	dir := t.TempDir()
	name, prod := writeProduct(t, dir, "index.json", []byte(ociIndex))
	ctx := runWithProducts(t, dir, map[string]attestation.Product{name: prod})

	a := New()
	require.NoError(t, a.Attest(ctx))
	assert.Contains(t, a.Subjects(), manifestSubjectKey(sha256Hex([]byte(ociIndex))))
}

// TestImageManifest_RejectsWhatIsNotAnImageManifest enumerates the shapes a
// product JSON file can take that are NOT a registry image manifest. Each one
// must yield no subject: a signed subject naming something that is not an
// image is undetectable downstream, a missed one only costs a query.
func TestImageManifest_RejectsWhatIsNotAnImageManifest(t *testing.T) {
	cases := map[string]string{
		"package.json":            `{"name":"x","version":"1.0.0"}`,
		"no mediaType":            `{"schemaVersion":2,"config":{"digest":"sha256:aa"},"layers":[]}`,
		"schemaVersion 1":         `{"schemaVersion":1,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":"sha256:aa"},"layers":[]}`,
		"unknown mediaType":       `{"schemaVersion":2,"mediaType":"application/vnd.cncf.helm.config.v1+json","config":{"digest":"sha256:aa"},"layers":[]}`,
		"manifest without config": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`,
		"manifest without layers": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:aa"}}`,
		"index without manifests": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}`,
		"index typed as manifest": `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","manifests":[]}`,
		"json array":              `[` + ecrManifest + `]`,
		"trailing data":           ecrManifest + `{}`,
		"not json":                `schemaVersion: 2`,
		"leading whitespace":      "\n" + ecrManifest,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			key, prod := writeProduct(t, dir, "manifest.json", []byte(body))
			ctx := runWithProducts(t, dir, map[string]attestation.Product{key: prod})
			a := New()
			_ = a.Attest(ctx)
			assert.Empty(t, a.ImageManifests)
			for k := range a.Subjects() {
				assert.False(t, strings.HasPrefix(k, "imagemanifest:"), "unexpected subject %s", k)
			}
		})
	}
}

func TestImageManifest_OversizedFileIsNotRead(t *testing.T) {
	dir := t.TempDir()
	// A valid manifest padded past the 4 MiB distribution-spec ceiling.
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(ecrManifest), &m))
	m["annotations"] = map[string]string{"pad": strings.Repeat("a", maxImageManifestSize)}
	body, err := json.Marshal(m)
	require.NoError(t, err)
	key, prod := writeProduct(t, dir, "manifest.json", body)
	ctx := runWithProducts(t, dir, map[string]attestation.Product{key: prod})
	a := New()
	_ = a.Attest(ctx)
	assert.Empty(t, a.ImageManifests)
}

// TestImageManifest_BytesChangedAfterMeasurementFailsClosed: the subject must
// name bytes the product attestor measured into the signed tree. A file that
// no longer hashes to its recorded product digest fails the attestation, as a
// tampered tarball does; it is never silently skipped, because a skip would
// let a swapped file pass as "no manifest here".
func TestImageManifest_BytesChangedAfterMeasurementFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key, prod := writeProduct(t, dir, "manifest.json", []byte(ecrManifest))
	prod.Digest = ociSha256Set(strings.Repeat("0", 64))
	ctx := runWithProducts(t, dir, map[string]attestation.Product{key: prod})
	a := New()
	err := a.Attest(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match")
	assert.Empty(t, a.ImageManifests)
}

// TestImageManifest_NeverABackRef: the subject is for finding evidence, never
// for reaching through it (docs/design/planned/image-manifest-subject.md 3.3; anchors
// doc M24e: the stamp union must not grow).
func TestImageManifest_NeverABackRef(t *testing.T) {
	dir := t.TempDir()
	key, prod := writeProduct(t, dir, "manifest.json", []byte(ecrManifest))
	ctx := runWithProducts(t, dir, map[string]attestation.Product{key: prod})
	a := New()
	require.NoError(t, a.Attest(ctx))
	assert.Empty(t, a.BackRefs())
}

// TestImageManifest_TruncatesPastTheCapWithoutFailing: a lookup-only subject
// never fails a build. The first maxImageManifests by path are kept and the
// rest counted.
func TestImageManifest_TruncatesPastTheCapWithoutFailing(t *testing.T) {
	dir := t.TempDir()
	products := map[string]attestation.Product{}
	for i := 0; i < maxImageManifests+1; i++ {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(ecrManifest), &m))
		m["annotations"] = map[string]string{"n": fmt.Sprint(i)}
		body, err := json.Marshal(m)
		require.NoError(t, err)
		key, prod := writeProduct(t, dir, fmt.Sprintf("m/%02d.json", i), body)
		products[key] = prod
	}
	ctx := runWithProducts(t, dir, products)
	a := New()
	require.NoError(t, a.Attest(ctx))
	require.Len(t, a.ImageManifests, maxImageManifests)
	assert.Equal(t, 1, a.ImageManifestsTruncated)
	assert.Equal(t, "m/00.json", a.ImageManifests[0].Path)
	assert.Equal(t, fmt.Sprintf("m/%02d.json", maxImageManifests-1), a.ImageManifests[maxImageManifests-1].Path)
}

// TestImageManifest_OnlyProductsAreConsidered: a manifest the step merely
// read (a material) never becomes a subject. Only ctx.Products() is consulted.
func TestImageManifest_OnlyProductsAreConsidered(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(ecrManifest), 0o600))
	ctx := runWithProducts(t, dir, map[string]attestation.Product{})
	a := New()
	_ = a.Attest(ctx)
	assert.Empty(t, a.ImageManifests)
}

func TestImageManifest_FieldIsInTheSchema(t *testing.T) {
	b, err := json.Marshal(New().Schema())
	require.NoError(t, err)
	assert.Contains(t, string(b), `"imagemanifests"`)
	assert.Contains(t, string(b), `"imagemanifeststruncated"`)
}
