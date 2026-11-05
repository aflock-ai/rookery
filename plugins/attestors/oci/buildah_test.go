// jade:ring local
// Copyright 2026 The Rookery Contributors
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
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const buildahDigest = "6f1c3e2a9d0b4c5e8f7a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6"

func writeDigestFile(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "digest")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func buildahPush(args ...string) *fakeCommandRunAttestor {
	return &fakeCommandRunAttestor{data: &commandrun.CommandRun{
		Cmd:      append([]string{"buildah", "push"}, args...),
		ExitCode: 0,
		Stdout:   "Getting image source signatures\nCopying blob 5f70bf18a086 done\nWriting manifest to image destination\n",
	}}
}

func TestParseBuildahPush(t *testing.T) {
	for name, tc := range map[string]struct {
		args      []string
		file, ref string
	}{
		"image and destination":         {[]string{"--digestfile", "d", "local/app:1", "docker://ghcr.io/acme/app:1"}, "d", "ghcr.io/acme/app:1"},
		"destination without transport": {[]string{"--digestfile=d", "ghcr.io/acme/app:1"}, "d", "ghcr.io/acme/app:1"},
		"bool and value flags":          {[]string{"--tls-verify=false", "--creds", "u:p", "-q", "--digestfile", "d", "--format", "oci", "i", "quay.io/a/b:t"}, "d", "quay.io/a/b:t"},
		"after --":                      {[]string{"--digestfile", "d", "--", "i", "quay.io/a/b:t"}, "d", "quay.io/a/b:t"},
		"no digestfile":                 {[]string{"i", "quay.io/a/b:t"}, "", ""},
		"repeated digestfile":           {[]string{"--digestfile", "a", "--digestfile", "b", "i", "quay.io/a/b:t"}, "", ""},
		"empty digestfile":              {[]string{"--digestfile=", "i", "quay.io/a/b:t"}, "", ""},
		"unknown flag":                  {[]string{"--digestfile", "d", "--frobnicate", "i", "quay.io/a/b:t"}, "", ""},
		"flag missing its value":        {[]string{"i", "quay.io/a/b:t", "--digestfile"}, "", ""},
		"oci layout destination":        {[]string{"--digestfile", "d", "i", "oci:/tmp/layout"}, "", ""},
		"archive destination":           {[]string{"--digestfile", "d", "i", "docker-archive:/tmp/x.tar"}, "", ""},
		"local storage":                 {[]string{"--digestfile", "d", "i", "containers-storage:i"}, "", ""},
		"unqualified destination":       {[]string{"--digestfile", "d", "app:1"}, "", ""},
		"namespaced short name":         {[]string{"--digestfile", "d", "i", "acme/app:1"}, "", ""},
		"docker namespaced short name":  {[]string{"--digestfile", "d", "i", "docker://acme/app:1"}, "", ""},
		"localhost registry":            {[]string{"--digestfile", "d", "i", "localhost/app:1"}, "d", "localhost/app:1"},
		"registry with port":            {[]string{"--digestfile", "d", "i", "localhost:5000/app:1"}, "d", "localhost:5000/app:1"},
		"no image":                      {[]string{"--digestfile", "d"}, "", ""},
		"three positionals":             {[]string{"--digestfile", "d", "a", "b/c", "d/e"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			file, ref, reason := parseBuildahPush(append([]string{"buildah", "push"}, tc.args...))
			if tc.ref == "" {
				assert.NotEmpty(t, reason, "an argv that names no registry push must give a reason")
				assert.Empty(t, ref)
				return
			}
			assert.Empty(t, reason)
			assert.Equal(t, tc.file, file)
			assert.Equal(t, tc.ref, ref)
		})
	}
}

func TestCollectRegistryDigests_BuildahPushDigestFile(t *testing.T) {
	for name, content := range map[string]string{"bare": "sha256:" + buildahDigest, "newline": "sha256:" + buildahDigest + "\n"} {
		t.Run(name, func(t *testing.T) {
			f := writeDigestFile(t, t.TempDir(), content)
			ctx := runTestAttestors(t, buildahPush("--digestfile", f, "local/app:1", "docker://ghcr.io/acme/app:1"))
			got := collectRegistryDigests(ctx)
			require.Len(t, got, 1)
			assert.Equal(t, "ghcr.io/acme/app:1", got[0].Reference)
			assert.Equal(t, buildahDigest, digestOf(t, got[0]))

			a := New()
			require.NoError(t, a.Attest(ctx), "a buildah push-only run is a complete digest-only attestation")
			assert.Contains(t, a.Subjects(), "registrydigest:ghcr.io/acme/app:1@sha256:"+buildahDigest)
		})
	}
}

func TestCollectRegistryDigests_BuildahPushRefusals(t *testing.T) {
	dir := t.TempDir()
	good := writeDigestFile(t, dir, "sha256:"+buildahDigest)
	bad := filepath.Join(dir, "bad")
	require.NoError(t, os.WriteFile(bad, []byte("sha256:"+buildahDigest+"\nsha256:"+buildahDigest+"\n"), 0o600))
	upper := filepath.Join(dir, "upper")
	require.NoError(t, os.WriteFile(upper, []byte("sha256:"+"ABCDEF"+buildahDigest[6:]), 0o600))

	failed := buildahPush("--digestfile", good, "i", "ghcr.io/acme/app:1")
	failed.data.ExitCode = 1
	for name, fake := range map[string]*fakeCommandRunAttestor{
		"no digestfile":       buildahPush("i", "ghcr.io/acme/app:1"),
		"missing digestfile":  buildahPush("--digestfile", filepath.Join(dir, "absent"), "i", "ghcr.io/acme/app:1"),
		"two digests":         buildahPush("--digestfile", bad, "i", "ghcr.io/acme/app:1"),
		"not lowercase hex":   buildahPush("--digestfile", upper, "i", "ghcr.io/acme/app:1"),
		"directory":           buildahPush("--digestfile", dir, "i", "ghcr.io/acme/app:1"),
		"failed push":         failed,
		"shell-wrapped":       {data: &commandrun.CommandRun{Cmd: []string{"sh", "-c", "buildah push --digestfile " + good + " i ghcr.io/acme/app:1"}}},
		"buildah with global": {data: &commandrun.CommandRun{Cmd: []string{"buildah", "--log-level", "debug", "push", "--digestfile", good, "i", "ghcr.io/acme/app:1"}}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := runTestAttestors(t, fake)
			assert.Empty(t, collectRegistryDigests(ctx), "no registry digest may be minted")
		})
	}
}

// productAt registers path as a product with the given sha256.
type productAt struct {
	path, sha256 string
}

func (p *productAt) Name() string                 { return "product-at" }
func (p *productAt) Type() string                 { return "test/product-at" }
func (p *productAt) RunType() attestation.RunType { return attestation.ProductRunType }
func (p *productAt) Schema() *jsonschema.Schema   { return nil }
func (p *productAt) Attest(_ *attestation.AttestationContext) error {
	return nil
}
func (p *productAt) Products() map[string]attestation.Product {
	return map[string]attestation.Product{p.path: {Digest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: p.sha256}}}
}

func TestCollectRegistryDigests_BuildahDigestFileBoundToItsProduct(t *testing.T) {
	dir := t.TempDir()
	f := writeDigestFile(t, dir, "sha256:"+buildahDigest)
	raw, err := os.ReadFile(f) //nolint:gosec // test file
	require.NoError(t, err)
	d, err := cryptoutil.CalculateDigestSetFromBytes(raw, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	require.NoError(t, err)
	sum := d[cryptoutil.DigestValue{Hash: crypto.SHA256}]

	t.Run("matches", func(t *testing.T) {
		ctx := runTestAttestors(t, buildahPush("--digestfile", f, "i", "ghcr.io/acme/app:1"), &productAt{path: f, sha256: sum})
		require.Len(t, collectRegistryDigests(ctx), 1)
	})
	t.Run("changed after measurement", func(t *testing.T) {
		ctx := runTestAttestors(t, buildahPush("--digestfile", f, "i", "ghcr.io/acme/app:1"), &productAt{path: f, sha256: buildahDigest})
		assert.Empty(t, collectRegistryDigests(ctx), "a digest file that no longer matches its product must not mint a subject")
	})
}
