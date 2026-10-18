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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two fixtures are real tool output, recorded 2026-10-18 on a Linux
// worker: syft 1.18.1 (`syft scan dir:src -o syft-json`, home path scrubbed)
// and zarf v0.88.0 (`zarf package create --sbom-out`). Both put "descriptor"
// and "schema" LAST in the file, far past the 512-byte window the product
// attestor sniffs, so the content sniff has to read the whole document. zarf
// names itself "zarf" in descriptor.name; its schema.url still points at
// anchore/syft, which is why the schema URL is the marker.
var syftFixtures = []struct{ name, dir, file string }{
	{"syft", "./boms/syft-json/", "demo.syft.json"},
	{"zarf", "./boms/zarf-syft-json/", "zarf-component-c.json"},
}

func runWith(t *testing.T, cwd string, sbom *SBOMAttestor) (*attestation.AttestationContext, error) {
	t.Helper()
	ctx, err := attestation.NewContext("test", []attestation.Attestor{product.New(), sbom},
		attestation.WithWorkingDir(cwd))
	require.NoError(t, err)
	return ctx, ctx.RunAttestors()
}

// Every syft-json producer we have a real file from is signed under the
// syft type, in both entry paths, and the predicate is the source document
// plus exactly one added key.
func TestSyftJSON_EveryRealFixtureIsSignedUnderItsOwnType(t *testing.T) {
	for _, fx := range syftFixtures {
		raw, err := os.ReadFile(filepath.Join(fx.dir, fx.file))
		require.NoError(t, err)

		for _, mode := range []string{"explicit-file", "product-set"} {
			t.Run(fx.name+"/"+mode, func(t *testing.T) {
				sbom := NewSBOMAttestor()
				cwd := fx.dir
				if mode == "explicit-file" {
					WithSBOMFile(fx.file)(sbom)
				} else {
					// A product-set file is found by content, not by name.
					cwd = t.TempDir()
					require.NoError(t, os.WriteFile(filepath.Join(cwd, "out.json"), raw, 0o600))
				}
				_, err := runWith(t, cwd, sbom)
				require.NoError(t, err)

				assert.Equal(t, SyftPredicateType, sbom.Type())
				out, err := sbom.MarshalJSON()
				require.NoError(t, err)

				var got, want map[string]any
				require.NoError(t, json.Unmarshal(out, &got))
				require.NoError(t, json.Unmarshal(raw, &want))
				assert.Equal(t, "syft", got["_sbomFormat"])
				delete(got, "_sbomFormat")
				assert.Equal(t, want, got, "predicate must be the observed document, nothing else")
			})
		}
	}
}

func TestSyftJSON_RegisteredPredicateType(t *testing.T) {
	assert.Equal(t, "https://aflock.ai/attestations/sbom/syft-json/v0.1", SyftPredicateType)
	assert.Contains(t, attestation.RegisteredTypes(Name), SyftPredicateType)
}

// Round trip: a signed syft predicate read back by a verifier is still syft.
func TestSyftJSON_UnmarshalKeepsTheType(t *testing.T) {
	for _, fx := range syftFixtures {
		raw, err := os.ReadFile(filepath.Join(fx.dir, fx.file))
		require.NoError(t, err)
		a := NewSBOMAttestor()
		require.NoError(t, a.UnmarshalJSON(raw))
		assert.Equal(t, SyftPredicateType, a.Type(), fx.name)
	}
}

// Identity: an image source anchors on the manifest digest like CycloneDX
// does; name and version become subjects. The shape of source is copied from
// a real `syft scan registry:alpine:3.20` run (type image, metadata.manifestDigest).
func TestSyftJSON_ImageSourceBackRefsManifestDigest(t *testing.T) {
	const digest = "c64c687cbea9300178b30c95835354e34c4e4febc4badfe27102879de0483b5e"
	body := `{"artifacts":[],"artifactRelationships":[],` +
		`"source":{"id":"x","name":"alpine","version":"3.20","type":"image","metadata":{"manifestDigest":"sha256:` + digest + `"}},` +
		`"descriptor":{"name":"syft","version":"1.18.1"},` +
		`"schema":{"version":"16.0.18","url":"https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.18.json"}}`
	cwd := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "img.json"), []byte(body), 0o600))

	sbom := NewSBOMAttestor()
	WithSBOMFile("img.json")(sbom)
	_, err := runWith(t, cwd, sbom)
	require.NoError(t, err) // an empty artifacts array is a valid SBOM of nothing

	assert.Equal(t, SyftPredicateType, sbom.Type())
	assert.Contains(t, sbom.Subjects(), "name:alpine")
	assert.Contains(t, sbom.Subjects(), "version:3.20")
	assert.Contains(t, sbom.BackRefs(), "imagedigest:"+digest)
}

// Refusal: a file that cannot be proved to be syft-json is never emitted as
// an empty SBOM. Each case is a different way for the document to be wrong.
func TestSyftJSON_MalformedIsRefusedWhenNamedExplicitly(t *testing.T) {
	good, err := os.ReadFile("./boms/syft-json/demo.syft.json")
	require.NoError(t, err)
	const schema = `"schema":{"version":"16.0.18","url":"https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.18.json"}`

	cases := map[string]string{
		"truncated":                    string(good[:len(good)-40]),
		"top-level array":              `[` + string(good) + `]`,
		"no artifacts":                 `{"source":{},"descriptor":{"name":"syft"},` + schema + `}`,
		"artifacts not an array":       `{"artifacts":{},` + schema + `}`,
		"artifacts null":               `{"artifacts":null,` + schema + `}`,
		"artifacts but no syft schema": `{"artifacts":[],"schema":{"url":"https://example.com/other.json"}}`,
		"empty object":                 `{}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cwd := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(cwd, "bad.json"), []byte(body), 0o600))
			sbom := NewSBOMAttestor()
			WithSBOMFile("bad.json")(sbom)
			assert.Error(t, sbom.Attest(newCtx(t, cwd)), "must refuse")
			assert.Nil(t, sbom.SBOMDocument, "no predicate may be produced")
			assert.NotEqual(t, SyftPredicateType, sbom.predicateType)
		})
	}
}

// A malformed product found by scanning is skipped (no predicate), the same
// as a bad SPDX or CycloneDX product, but it is never signed as an empty SBOM.
func TestSyftJSON_MalformedProductIsSkipped(t *testing.T) {
	good, err := os.ReadFile("./boms/syft-json/demo.syft.json")
	require.NoError(t, err)
	cwd := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "trunc.json"), good[:len(good)-40], 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "other.json"), []byte(`{"artifacts":[],"schema":{"url":"https://example.com/x.json"}}`), 0o600))

	sbom := NewSBOMAttestor()
	_, _ = runWith(t, cwd, sbom) // the sbom attestor soft-errors: nothing to attest
	assert.Nil(t, sbom.SBOMDocument)
	assert.Empty(t, sbom.Subjects())
}

// Regression guard: the other two formats keep their types.
func TestSyftJSON_DoesNotStealOtherFormats(t *testing.T) {
	for dir, want := range map[string]string{
		"./boms/spdx-2.3/alpine.spdx-2-3.json":        SPDXPredicateType,
		"./boms/cyclonedx-json/alpine.cyclonedx.json": CycloneDxPredicateType,
	} {
		raw, err := os.ReadFile(dir)
		require.NoError(t, err)
		got, ok := sniffPredicateType(raw)
		require.True(t, ok)
		assert.Equal(t, want, got)
	}
}

// Identity of a directory source: a scanned path names nothing (zarf's is a
// random /tmp dir), a name the user chose does.
// The committed syft fixture is the real case: name "src" equals metadata.path "src".
func TestSyftJSON_RealDirectoryScanFixtureHasNoNameIdentity(t *testing.T) {
	sbom := NewSBOMAttestor()
	WithSBOMFile("demo.syft.json")(sbom)
	_, err := runWith(t, "./boms/syft-json/", sbom)
	require.NoError(t, err)
	for k := range sbom.Subjects() {
		assert.False(t, strings.HasPrefix(k, "name:"), "scanned path became an identity: %s", k)
	}
	for k := range sbom.BackRefs() {
		assert.False(t, strings.HasPrefix(k, "name:"), "scanned path became a backref: %s", k)
	}
}

func TestSyftJSON_DirectorySourceNameOnlyCountsWhenChosen(t *testing.T) {
	const tail = `"artifacts":[],"descriptor":{"name":"syft"},"schema":{"url":"https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.18.json"}}`
	cases := []struct {
		doc         string
		wantSubject string // "" means no name: subject at all
	}{
		{`{"source":{"name":"/tmp/zarf-3152329971","version":"","type":"directory"},` + tail, ""},
		{`{"source":{"name":".","version":"","type":"directory"},` + tail, ""},
		{`{"source":{"name":"demo-app","version":"1.0.0","type":"directory"},` + tail, "name:demo-app"},
		// syft's default name is the path argument itself, relative or not:
		// two unrelated scans of a directory called "src" must not share an identity.
		{`{"source":{"name":"src","version":"","type":"directory","metadata":{"path":"src"}},` + tail, ""},
		{`{"source":{"name":"pkg/app","version":"","type":"file","metadata":{"path":"pkg/app"}},` + tail, ""},
		// a chosen name over the same path is kept
		{`{"source":{"name":"demo-app","version":"1.0.0","type":"directory","metadata":{"path":"src"}},` + tail, "name:demo-app"},
	}
	for _, c := range cases {
		cwd := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(cwd, "s.json"), []byte(c.doc), 0o600))
		sbom := NewSBOMAttestor()
		WithSBOMFile("s.json")(sbom)
		_, err := runWith(t, cwd, sbom)
		require.NoError(t, err)
		var names []string
		for k := range sbom.Subjects() {
			if strings.HasPrefix(k, "name:") {
				names = append(names, k)
			}
		}
		if c.wantSubject == "" {
			assert.Empty(t, names, c.doc)
		} else {
			assert.Equal(t, []string{c.wantSubject}, names, c.doc)
		}
	}
}

func newCtx(t *testing.T, cwd string) *attestation.AttestationContext {
	t.Helper()
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(cwd))
	require.NoError(t, err)
	return ctx
}
