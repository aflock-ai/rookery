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

package testkit

import (
	"crypto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
)

func materialsManifest(mode, from string) string {
	m := "schema_version: '0.1'\nattestor: example\nsetup:\n  mode: " + mode + "\n  input: out.json\n"
	if from != "" {
		m += "  materials_from: " + from + "\n"
	}
	return m + "expect:\n  predicate_type: example\n"
}

// TestLoadFixtureResolvesMaterialsFrom pins setup.materials_from: a directory
// strictly under the fixture, in product mode, and every other spelling is a
// load error rather than a replay with no (or the wrong) materials.
func TestLoadFixtureResolvesMaterialsFrom(t *testing.T) {
	for _, tc := range []struct {
		name, mode, from, wantErr string
	}{
		{name: "subdir", mode: ModeProduct, from: "recording-input"},
		{name: "not-declared", mode: ModeProduct},
		{name: "not-product-mode", mode: ModeWorkdir, from: "recording-input", wantErr: "only product mode"},
		{name: "missing", mode: ModeProduct, from: "absent", wantErr: "is not a directory under the fixture"},
		{name: "a-file", mode: ModeProduct, from: "out.json", wantErr: "is not a directory under the fixture"},
		{name: "the-fixture-itself", mode: ModeProduct, from: ".", wantErr: "is not a directory under the fixture"},
		{name: "escapes", mode: ModeProduct, from: "../outside", wantErr: "is not a directory under the fixture"},
		// filepath.WalkDir does not follow a symlinked root, so an accepted
		// symlink would replay with no materials at all.
		{name: "a symlink to a directory", mode: ModeProduct, from: "linked", wantErr: "is not a directory under the fixture"},
		{name: "through a symlinked parent", mode: ModeProduct, from: "linked-parent/inner", wantErr: "is not a directory under the fixture"},
		{name: "a symlink out of the fixture", mode: ModeProduct, from: "out", wantErr: "is not a directory under the fixture"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "outside", "inner"), 0o750); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "fx")
			if err := os.MkdirAll(filepath.Join(dir, "recording-input"), 0o750); err != nil {
				t.Fatal(err)
			}
			for link, target := range map[string]string{
				"linked": "recording-input", "linked-parent": filepath.Join(root, "outside"), "out": filepath.Join(root, "outside"),
			} {
				if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
					t.Fatal(err)
				}
			}
			mustWrite(t, filepath.Join(dir, "out.json"), []byte(`{}`))
			mustWrite(t, filepath.Join(dir, ManifestFile), []byte(materialsManifest(tc.mode, tc.from)))
			fx, err := LoadFixture(dir)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("LoadFixture error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadFixture: %v", err)
			}
			want := ""
			if tc.from != "" {
				want = filepath.Join(dir, tc.from)
			}
			if fx.MaterialsDir != want {
				t.Fatalf("MaterialsDir = %q, want %q", fx.MaterialsDir, want)
			}
		})
	}
}

// materialsSeen is a post-product target that records the context's materials
// and checks each one's bytes are on disk under the working directory.
type materialsSeen struct {
	Materials map[string]cryptoutil.DigestSet `json:"materials"`
	OnDisk    map[string]bool                 `json:"onDisk"`
}

func (m *materialsSeen) Name() string                 { return "materials-seen" }
func (m *materialsSeen) Type() string                 { return "https://example.test/materials-seen/v0.1" }
func (m *materialsSeen) RunType() attestation.RunType { return attestation.PostProductRunType }
func (m *materialsSeen) Schema() *jsonschema.Schema   { return jsonschema.Reflect(m) }
func (m *materialsSeen) Attest(ctx *attestation.AttestationContext) error {
	m.Materials = ctx.Materials()
	m.OnDisk = map[string]bool{}
	for path, want := range m.Materials {
		got, err := cryptoutil.CalculateDigestSetFromFile(filepath.Join(ctx.WorkingDir(), path), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		m.OnDisk[path] = err == nil && got.Equal(want)
	}
	return nil
}

// TestProductReplayRecordsEveryMaterialsFromFile pins the driver side: every
// regular file under materials_from, nested ones included, is a material
// keyed by its slash path under that directory, with the digest of bytes that
// sit at that path in the working directory; the product is not a material;
// and a fixture that declares none gets no materials.
func TestProductReplayRecordsEveryMaterialsFromFile(t *testing.T) {
	src := t.TempDir()
	files := map[string]string{"vuln.py": "import os\n", "pkg/a.py": "a = 1\n", "pkg/deep/b.txt": "b\n"}
	for rel, body := range files {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, p, []byte(body))
	}
	input := filepath.Join(t.TempDir(), "out.json")
	mustWrite(t, input, []byte(`{}`))

	for _, tc := range []struct {
		name string
		from string
		want int
	}{
		{name: "declared", from: src, want: len(files)},
		{name: "not-declared", from: "", want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &materialsSeen{}
			fx := &Fixture{Name: tc.name, Attestor: "materials-seen", Mode: ModeProduct, InputPath: input,
				MimeType: "application/json", MaterialsDir: tc.from}
			res := RunAttestorWithFixture(t, fx, WithAttestor(target))
			if res.RunErr != nil {
				t.Fatalf("run: %v", res.RunErr)
			}
			if len(target.Materials) != tc.want {
				t.Fatalf("materials = %v, want %d of them", target.Materials, tc.want)
			}
			for rel := range files {
				if tc.want == 0 {
					break
				}
				if _, ok := target.Materials[rel]; !ok {
					t.Errorf("material %q missing from %v", rel, target.Materials)
				}
				if !target.OnDisk[rel] {
					t.Errorf("material %q digest does not match the bytes in the working directory", rel)
				}
			}
			if _, ok := target.Materials["out.json"]; ok {
				t.Error("the product must not be recorded as a material")
			}
		})
	}
}

// A material whose path is the staged product's (or any file already in the
// working directory) is refused, whatever its bytes: overwriting it would hand
// the attestor pre-command input in place of the recorded output.
func TestMaterializeMaterialsNeverOverwritesTheProduct(t *testing.T) {
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	for name, materialBytes := range map[string]string{"different bytes": "{\"input\":true}", "same bytes": "{\"out\":1}"} {
		t.Run(name, func(t *testing.T) {
			src, dst := t.TempDir(), t.TempDir()
			mustWrite(t, filepath.Join(dst, "semgrep.json"), []byte("{\"out\":1}"))
			mustWrite(t, filepath.Join(src, "vuln.py"), []byte("x = 1\n"))
			mustWrite(t, filepath.Join(src, "semgrep.json"), []byte(materialBytes))
			if _, err := materializeMaterials(src, dst, hashes); err == nil {
				t.Fatal("materializeMaterials overwrote the staged product")
			}
			got, err := os.ReadFile(filepath.Join(dst, "semgrep.json"))
			if err != nil || string(got) != "{\"out\":1}" {
				t.Fatalf("the product's bytes changed to %q (%v)", got, err)
			}
		})
	}
}

// A tree the replay cannot record exactly is an error, never a shorter
// material set: a symlinked file, a symlinked subdirectory, or no file at all.
func TestMaterializeMaterialsRefusesWhatItCannotRecord(t *testing.T) {
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	for name, build := range map[string]func(t *testing.T, src string){
		"empty": func(*testing.T, string) {},
		"symlinked file": func(t *testing.T, src string) {
			mustWrite(t, filepath.Join(src, "real.py"), []byte("x = 1\n"))
			if err := os.Symlink(filepath.Join(src, "real.py"), filepath.Join(src, "link.py")); err != nil {
				t.Fatal(err)
			}
		},
		"symlinked subdirectory": func(t *testing.T, src string) {
			mustWrite(t, filepath.Join(src, "real.py"), []byte("x = 1\n"))
			if err := os.Symlink(t.TempDir(), filepath.Join(src, "sub")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			src := t.TempDir()
			build(t, src)
			if _, err := materializeMaterials(src, t.TempDir(), hashes); err == nil {
				t.Fatal("materializeMaterials accepted a tree it cannot record exactly")
			}
		})
	}
}
