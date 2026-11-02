// jade:ring local
//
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

package editorextensions

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func digestOf(s string) string {
	ds, _, _ := digestReader(strings.NewReader(s), 1<<20)
	return ds
}

// verifyReference is the upstream side of the incident shape: 2.1.312 for
// darwin-arm64 with a clean extension.js; 2.1.313 never existed upstream.
func verifyReference(t *testing.T) *Reference {
	t.Helper()
	raw := `{"extensions":[{"id":"Anthropic.Claude-Code","releases":[
	  {"version":"2.1.312","target_platform":"darwin-arm64","files":{
	    "package.json":"` + digestOf(`{"publisher":"anthropic","name":"claude-code","version":"2.1.312"}`) + `",
	    "dist/extension.js":"` + digestOf("clean") + `"}},
	  {"version":"2.1.311","target_platform":"universal","files":{
	    "package.json":"` + digestOf("p311") + `"}}]}]}`
	ref, err := LoadReference(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadReference: %v", err)
	}
	return ref
}

func verifyInventory(exts []Extension, gaps []Gap) *Attestor {
	a := &Attestor{Extensions: exts, Gaps: gaps}
	for _, er := range editorRoots {
		a.Roots = append(a.Roots, Root{Editor: er.Editor, Path: "~/" + er.Rel, Present: er.Editor == "cursor"})
	}
	return a
}

// Evidence that the walk ran is every editor root, each once. An inventory
// without it (never run, or truncated) is INCOMPLETE however clean its
// extensions look; a walk that ran and found nothing is not affected.
func TestCheckRequiresEveryEditorRoot(t *testing.T) {
	ref := verifyReference(t)
	if r := Check(&Attestor{}, ref); NotAffected(r) || len(r) != 1 || r[0].Verdict != Incomplete {
		t.Fatalf("an inventory that never ran: %+v", r)
	}
	missing := verifyInventory([]Extension{cleanExt()}, nil)
	missing.Roots = missing.Roots[1:]
	if r := Check(missing, ref); NotAffected(r) {
		t.Fatalf("an inventory missing a root: %+v", r)
	}
	twice := verifyInventory(nil, nil)
	twice.Roots = append(twice.Roots, twice.Roots[0])
	if r := Check(twice, ref); NotAffected(r) {
		t.Fatalf("an inventory with a root twice: %+v", r)
	}
	a := New()
	a.inventory(t.TempDir())
	if r := Check(a, ref); !NotAffected(r) || len(r) != 0 {
		t.Fatalf("a walk of a home with no editors: %+v", r)
	}
}

type failingReader struct{ body string }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.body == "" {
		return 0, errors.New("disk gone")
	}
	n := copy(p, f.body)
	f.body = f.body[n:]
	return n, nil
}

func TestLoadReferenceNeedsEOF(t *testing.T) {
	if _, err := LoadReference(strings.NewReader("{\"extensions\":[]}\n\t ")); err != nil {
		t.Fatalf("trailing whitespace refused: %v", err)
	}
	for _, raw := range []string{`{"extensions":[]} }`, `{"extensions":[]}]`, `{"extensions":[]} x`} {
		if _, err := LoadReference(strings.NewReader(raw)); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	if _, err := LoadReference(&failingReader{body: `{"extensions":[]}`}); err == nil {
		t.Error("a reader that fails after the object was accepted")
	}
}

func cleanExt() Extension {
	return Extension{
		Editor: "cursor", Dir: "anthropic.claude-code-2.1.312-darwin-arm64",
		ID: "anthropic.claude-code", Version: "2.1.312", TargetPlatform: "darwin-arm64",
		Files: []File{
			{Path: ".vsixmanifest", SHA256: digestOf("manifest")},
			{Path: "dist/extension.js", SHA256: digestOf("clean")},
			{Path: "package.json", SHA256: digestOf(`{"publisher":"anthropic","name":"claude-code","version":"2.1.312"}`)},
		},
		Complete: true,
	}
}

func TestCheckVerdicts(t *testing.T) {
	ref := verifyReference(t)
	for _, tc := range []struct {
		name   string
		mutate func(e *Extension)
		gaps   []Gap
		want   Verdict
	}{
		{"untouched install", func(*Extension) {}, nil, Match},
		{"loader prepended to extension.js", func(e *Extension) { e.Files[1].SHA256 = digestOf("loader+clean") }, nil, Tampered},
		{"extra file", func(e *Extension) {
			e.Files = append(e.Files, File{Path: "dist/loader.js", SHA256: digestOf("x")})
		}, nil, Tampered},
		{"a file replaced by a symlink", func(e *Extension) { e.Files[1] = File{Path: "dist/extension.js", Symlink: "/tmp/evil.js"} }, nil, Tampered},
		{"installer manifest as a symlink is extra", func(e *Extension) { e.Files[0] = File{Path: ".vsixmanifest", Symlink: "x"} }, nil, Tampered},
		{"upstream file missing from a complete inventory", func(e *Extension) { e.Files = e.Files[:1] }, nil, Tampered},
		{"upstream file missing behind a gap", func(e *Extension) { e.Files = e.Files[:2]; e.Complete = false },
			[]Gap{{Path: "~/.cursor/extensions/anthropic.claude-code-2.1.312-darwin-arm64/package.json", Reason: "unreadable"}}, Incomplete},
		{"a gap with every file present", func(e *Extension) { e.Complete = false }, nil, Incomplete},
		{"a differing file behind a gap is still tampered", func(e *Extension) {
			e.Files[1].SHA256 = digestOf("loader")
			e.Complete = false
		}, nil, Tampered},
		{"version that never shipped", func(e *Extension) { e.Version = "2.1.313" }, nil, UnknownVersion},
		{"known version on another platform", func(e *Extension) { e.TargetPlatform = "win32-x64" }, nil, Unindexed},
		{"id not indexed", func(e *Extension) { e.ID = "other.ext" }, nil, Unindexed},
		{"no identity", func(e *Extension) { e.ID, e.Version = "", "" }, nil, Incomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ext := cleanExt()
			tc.mutate(&ext)
			res := Check(verifyInventory([]Extension{ext}, tc.gaps), ref)
			if len(res) != 1 {
				t.Fatalf("results = %+v, want one (a gap inside the extension is its own result's business)", res)
			}
			if res[0].Verdict != tc.want {
				t.Fatalf("verdict = %s (%s), want %s", res[0].Verdict, res[0].Reason, tc.want)
			}
			if NotAffected(res) != (tc.want == Match) {
				t.Errorf("NotAffected = %v for %s", NotAffected(res), tc.want)
			}
		})
	}
}

// A universal release matches an install whose platform is recorded as
// "undefined" or "universal": both normalize to "".
func TestCheckUniversalRelease(t *testing.T) {
	ext := Extension{Editor: "cursor", Dir: "anthropic.claude-code-2.1.311", ID: "anthropic.claude-code", Version: "2.1.311",
		Files: []File{{Path: "package.json", SHA256: digestOf("p311")}}, Complete: true}
	res := Check(verifyInventory([]Extension{ext}, nil), verifyReference(t))
	if res[0].Verdict != Match {
		t.Fatalf("verdict = %s (%s)", res[0].Verdict, res[0].Reason)
	}
}

// A gap outside every extension (a symlinked or unreadable entry in the
// extensions dir) may hide a whole extension, so it is its own INCOMPLETE
// result, and missing evidence is never "nothing installed".
func TestCheckGapOutsideAnyExtensionAndMissingInventory(t *testing.T) {
	inv := verifyInventory([]Extension{cleanExt()}, []Gap{
		{Path: "~/.cursor/extensions/evil", Reason: "symlinked entry not followed"},
		{Path: "~/.cursor/extensions/anthropic.claude-code-2.1.312-darwin-arm64-other", Reason: "unreadable"},
	})
	res := Check(inv, verifyReference(t))
	if len(res) != 3 || res[0].Verdict != Match || res[1].Verdict != Incomplete || res[2].Verdict != Incomplete {
		t.Fatalf("results = %+v", res)
	}
	if res[2].Path != "~/.cursor/extensions/anthropic.claude-code-2.1.312-darwin-arm64-other" {
		t.Errorf("a sibling dir sharing the extension's name as a prefix was taken as inside it: %+v", res[2])
	}
	if NotAffected(res) {
		t.Error("NotAffected with gaps outside any extension")
	}
	if r := Check(nil, verifyReference(t)); len(r) != 1 || r[0].Verdict != Incomplete || NotAffected(r) {
		t.Errorf("Check(nil) = %+v", r)
	}
	if r := Check(verifyInventory([]Extension{cleanExt()}, nil), nil); r[0].Verdict != Unindexed {
		t.Errorf("no reference: %+v", r)
	}
}

func TestLoadReferenceRefusesAmbiguity(t *testing.T) {
	d := digestOf("x")
	for _, tc := range []struct{ name, raw string }{
		{"unknown field", `{"extensions":[],"x":1}`},
		{"trailing data", `{"extensions":[]} {}`},
		{"id twice, case-folded", `{"extensions":[{"id":"a.b","releases":[]},{"id":"A.B","releases":[]}]}`},
		{"empty id", `{"extensions":[{"id":"","releases":[]}]}`},
		{"release twice, platform-folded", `{"extensions":[{"id":"a.b","releases":[
			{"version":"1","target_platform":"universal","files":{"p":"` + d + `"}},
			{"version":"1","target_platform":"","files":{"p":"` + d + `"}}]}]}`},
		{"empty version", `{"extensions":[{"id":"a.b","releases":[{"version":"","files":{"p":"` + d + `"}}]}]}`},
		{"no files", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{}}]}]}`},
		{"dot-dot path", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{"../p":"` + d + `"}}]}]}`},
		{"absolute path", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{"/p":"` + d + `"}}]}]}`},
		{"unclean path", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{"./p":"` + d + `"}}]}]}`},
		{"backslash path", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{"a\\p":"` + d + `"}}]}]}`},
		{"uppercase digest", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{"p":"` + strings.ToUpper(d) + `"}}]}]}`},
		{"short digest", `{"extensions":[{"id":"a.b","releases":[{"version":"1","files":{"p":"abc"}}]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadReference(strings.NewReader(tc.raw)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// End to end: the inventory the attestor takes from a real tree, checked
// against a reference built from the same bytes, is MATCH; prepend a loader
// and it is TAMPERED.
func TestCheckAgainstARealInventory(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".cursor", "extensions", "anthropic.claude-code-2.1.312-darwin-arm64")
	pkg := `{"publisher":"anthropic","name":"claude-code","version":"2.1.312","__metadata":{"targetPlatform":"darwin-arm64"}}`
	write := func(rel, body string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", pkg)
	write("dist/extension.js", "clean")
	ref, err := LoadReference(strings.NewReader(`{"extensions":[{"id":"anthropic.claude-code","releases":[{"version":"2.1.312","target_platform":"darwin-arm64","files":{
		"package.json":"` + digestOf(pkg) + `","dist/extension.js":"` + digestOf("clean") + `"}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a := New()
	a.inventory(home)
	if res := Check(a, ref); !NotAffected(res) || len(res) != 1 {
		t.Fatalf("clean tree: %+v", res)
	}
	write("dist/extension.js", "loader;clean")
	a = New()
	a.inventory(home)
	res := Check(a, ref)
	if len(res) != 1 || res[0].Verdict != Tampered || len(res[0].Differ) != 1 || res[0].Differ[0] != "dist/extension.js" {
		t.Fatalf("tampered tree: %+v", res)
	}
}
