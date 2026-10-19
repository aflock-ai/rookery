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
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// TestEveryFixturePathKindRefusesASymlink plants a symlink at every kind of
// path the harness reads or writes for a fixture, and requires a refusal for
// each: the input, a workdir file, the recorded attestation, the golden (as a
// file and through a symlinked directory), an http-mock response, the staged
// product, the duplicate product, and a materials_from root and file. The
// symlink points at a file outside the fixture whose bytes must survive.
func TestEveryFixturePathKindRefusesASymlink(t *testing.T) {
	const outsideBytes = `{"outside":true}`
	type env struct{ dir, outside, outsideFile string }
	setup := func(t *testing.T) env {
		t.Helper()
		root := t.TempDir()
		e := env{dir: filepath.Join(root, "fx"), outside: filepath.Join(root, "outside")}
		e.outsideFile = filepath.Join(e.outside, "target.json")
		for _, d := range []string{e.dir, e.outside, filepath.Join(e.dir, "recording-input")} {
			if err := os.MkdirAll(d, 0o750); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite(t, e.outsideFile, []byte(outsideBytes))
		for _, f := range []string{"out.json", "work.txt", "golden.json", "resp.json", "recording-input/vuln.py"} {
			mustWrite(t, filepath.Join(e.dir, f), []byte(`{}`))
		}
		recordedCollection(t, e.dir, map[string]any{"cmd": []string{"true"}, "exitcode": 0})
		if err := os.Symlink(e.outsideFile, filepath.Join(e.dir, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(e.outside, filepath.Join(e.dir, "linkdir")); err != nil {
			t.Fatal(err)
		}
		return e
	}
	manifest := func(input, workdir, attestation, golden, materials string) string {
		m := "schema_version: '0.1'\nattestor: example\nsetup:\n  mode: product\n  input: " + input +
			"\n  workdir: [" + workdir + "]\n"
		if materials != "" {
			m += "  materials_from: " + materials + "\n"
		}
		return m + "recording:\n  attestation: " + attestation + "\nexpect:\n  predicate_type: example\n  golden: " + golden + "\n"
	}
	load := func(input, workdir, attestation, golden, materials string) func(t *testing.T, e env) error {
		return func(t *testing.T, e env) error {
			mustWrite(t, filepath.Join(e.dir, ManifestFile), []byte(manifest(input, workdir, attestation, golden, materials)))
			_, err := LoadFixture(e.dir)
			return err
		}
	}
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}

	kinds := map[string]func(t *testing.T, e env) error{
		"input":                load("link", "work.txt", "attestation.json", "golden.json", ""),
		"workdir":              load("out.json", "link", "attestation.json", "golden.json", ""),
		"recorded attestation": load("out.json", "work.txt", "link", "golden.json", ""),
		"golden":               load("out.json", "work.txt", "attestation.json", "link", ""),
		"golden through a dir": load("out.json", "work.txt", "attestation.json", "linkdir/new.json", ""),
		"materials_from root":  load("out.json", "work.txt", "attestation.json", "golden.json", "linkdir"),
		"http-mock response": func(_ *testing.T, e env) error {
			_, err := readFixturePath(e.dir, filepath.Join(e.dir, "link"))
			return err
		},
		"staged product": func(_ *testing.T, e env) error {
			return stageFile(filepath.Join(e.dir, "link"), []byte(`{"product":1}`))
		},
		"duplicate product": func(_ *testing.T, e env) error {
			return stageFile(filepath.Join(e.dir, "link"), []byte("{\"product\":1}\n"))
		},
		"materials_from a file": func(t *testing.T, e env) error {
			if err := os.Symlink(e.outsideFile, filepath.Join(e.dir, "recording-input", "linked.py")); err != nil {
				t.Fatal(err)
			}
			_, err := materializeMaterials(filepath.Join(e.dir, "recording-input"), t.TempDir(), hashes)
			return err
		},
	}
	// The all-regular fixture loads, so each refusal below is the symlink's.
	if err := load("out.json", "work.txt", "attestation.json", "golden.json", "recording-input")(t, setup(t)); err != nil {
		t.Fatalf("the all-regular fixture must load: %v", err)
	}
	for name, op := range kinds {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			if err := op(t, e); err == nil {
				t.Errorf("%s: a symlinked path was accepted", name)
			}
			if got, err := os.ReadFile(e.outsideFile); err != nil || string(got) != outsideBytes {
				t.Errorf("%s: the file outside the fixture changed to %q (%v)", name, got, err)
			}
		})
	}
}
