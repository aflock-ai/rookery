// jade:ring local

// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package buildinputs

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	repoA = "0b0f7a52-4a4e-4c3c-9d55-6f1b2a3c4d5e"
	repoB = "7c1e0d9a-1111-4b2b-8c3c-0a1b2c3d4e5f"
	blob1 = "1111111111111111111111111111111111111111"
	blob2 = "2222222222222222222222222222222222222222"
	blob3 = "3333333333333333333333333333333333333333"
)

func vectorPolicy() (Policy, []TreeFile) {
	p := Policy{Targets: []Target{
		{Name: "app", Inputs: []string{"cmd/**", "go.mod"}, Command: []string{"go", "build", "-o", "dist/app", "./cmd"}, Product: "dist/app", Depends: []string{"lib"}},
		{Name: "lib", Inputs: []string{"lib/*.go"}, Command: []string{"make", "lib"}, Product: "dist/lib.a"},
	}}
	tree := []TreeFile{
		{Path: "go.mod", Mode: "100644", Blob: blob1},
		{Path: "cmd/main.go", Mode: "100644", Blob: blob2},
		{Path: "lib/a.go", Mode: "100644", Blob: blob3},
		{Path: "lib/sub/b.go", Mode: "100644", Blob: blob1},
		{Path: "README.md", Mode: "100644", Blob: blob2},
	}
	return p, tree
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestDigestVector spells the v2 construction out byte for byte. cilock and
// the platform both call Digests, so this pins what both sides sign and look
// up; a change here is a new DigestVersion, never an edit.
func TestDigestVector(t *testing.T) {
	p, tree := vectorPolicy()
	got, err := Digests(repoA, p, tree)
	if err != nil {
		t.Fatal(err)
	}
	lib := sum("cilock-build-inputs/v2\nrepository " + repoA + "\ntarget lib\ninputs 1\nlib/*.go\n" +
		"command 2\nmake\nlib\nproduct dist/lib.a\n" +
		"files 1\nlib/a.go\x00100644 " + blob3 + "\ndepends 0\n")
	app := sum("cilock-build-inputs/v2\nrepository " + repoA + "\ntarget app\ninputs 2\ncmd/**\ngo.mod\n" +
		"command 5\ngo\nbuild\n-o\ndist/app\n./cmd\nproduct dist/app\n" +
		"files 2\ncmd/main.go\x00100644 " + blob2 + "\ngo.mod\x00100644 " + blob1 + "\ndepends 1\nlib\x00" + lib + "\n")
	if got["lib"] != (Digest{Sum: lib, Files: 1}) {
		t.Errorf("lib = %+v, want %s over 1 file", got["lib"], lib)
	}
	if got["app"] != (Digest{Sum: app, Files: 2}) {
		t.Errorf("app = %+v, want %s over 2 files", got["app"], app)
	}
}

func TestDigestMovesWithEveryInput(t *testing.T) {
	p, tree := vectorPolicy()
	base, err := Digests(repoA, p, tree)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() (Policy, []TreeFile) {
		q, tr := vectorPolicy()
		return q, tr
	}
	cases := map[string]func() (string, Policy, []TreeFile){
		"repository": func() (string, Policy, []TreeFile) { q, tr := clone(); return repoB, q, tr },
		"covered blob": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			tr[1].Blob = blob3
			return repoA, q, tr
		},
		"file becomes a symlink": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			tr[1].Mode = "120000"
			return repoA, q, tr
		},
		"file becomes executable": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			tr[1].Mode = "100755"
			return repoA, q, tr
		},
		"gitlink": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			tr = append(tr, TreeFile{Path: "cmd/vendored", Mode: "160000", Blob: blob1})
			return repoA, q, tr
		},
		"glob": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			q.Targets[0].Inputs = []string{"cmd/**", "go.*"}
			return repoA, q, tr
		},
		"command": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			q.Targets[0].Command = append(q.Targets[0].Command, "-tags=fips")
			return repoA, q, tr
		},
		"product": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			q.Targets[0].Product = "dist/app2"
			return repoA, q, tr
		},
		"dependency's command": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			q.Targets[1].Command = []string{"make", "lib", "-j8"}
			return repoA, q, tr
		},
		"dependency's input": func() (string, Policy, []TreeFile) {
			q, tr := clone()
			tr[2].Blob = blob1
			return repoA, q, tr
		},
	}
	for name, mk := range cases {
		repo, q, tr := mk()
		got, err := Digests(repo, q, tr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got["app"].Sum == base["app"].Sum {
			t.Errorf("%s: app's digest did not move", name)
		}
	}
	// An uncovered file and tree order move nothing.
	_, tree2 := vectorPolicy()
	tree2[4].Blob = blob1
	tree2[0], tree2[3] = tree2[3], tree2[0]
	got, err := Digests(repoA, p, tree2)
	if err != nil {
		t.Fatal(err)
	}
	if got["app"] != base["app"] || got["lib"] != base["lib"] {
		t.Errorf("an uncovered file or the tree's order moved a digest: %+v vs %+v", got, base)
	}
}

// Two targets with equal inputs differ by name, so one never answers the other.
func TestDigestBindsTheTargetName(t *testing.T) {
	tree := []TreeFile{{Path: "a.go", Mode: "100644", Blob: blob1}}
	p := Policy{Targets: []Target{
		{Name: "one", Inputs: []string{"*.go"}, Command: []string{"x"}, Product: "out"},
		{Name: "two", Inputs: []string{"*.go"}, Command: []string{"x"}, Product: "out"},
	}}
	got, err := Digests(repoA, p, tree)
	if err != nil {
		t.Fatal(err)
	}
	if got["one"].Sum == got["two"].Sum {
		t.Fatal("two targets with equal inputs share a digest")
	}
}

func TestMatchGlob(t *testing.T) {
	for _, c := range []struct {
		g, p string
		want bool
	}{
		{"**/*.go", "a.go", true},
		{"**/*.go", "x/y/a.go", true},
		{"cmd/**", "cmd/a/b", true},
		{"cmd/**", "cmd", true},
		{"cmd/*", "cmd/a/b", false},
		{"*.go", "x/a.go", false},
		{"go.mod", "sub/go.mod", false},
		{"lib/?.go", "lib/a.go", true},
	} {
		if got := MatchGlob(c.g, c.p); got != c.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", c.g, c.p, got, c.want)
		}
	}
}

func TestMatchesUnder(t *testing.T) {
	for _, c := range []struct {
		g, dir string
		want   bool
	}{
		{"vendor/**/*.go", "vendor", true},
		{"**/*.go", "a/b", true},
		{"cmd/**", "cmd", true},
		{"cmd/*", "cmd", true},
		{"cmd/*", "cmd/a", false},
		{"*.go", "vendor", false},
		{"lib/*.go", "vendor", false},
		{"vendor/x/*.go", "vendor", true},
		{"vendor/x/*.go", "vendor/y", false},
		{"go.mod", "go.mod", false},
	} {
		if got := MatchesUnder(c.g, c.dir); got != c.want {
			t.Errorf("MatchesUnder(%q, %q) = %v, want %v", c.g, c.dir, got, c.want)
		}
	}
}

// A submodule covered only through a descendant glob (vendor/**/*.go, which
// the gitlink entry vendor itself does not match) is in the digest: moving
// its pin, or retargeting a directory symlink there, moves the digest
// (Codex, #18093 round 5). A gitlink no glob reaches stays out.
func TestDigestBindsAGitlinkUnderADescendantGlob(t *testing.T) {
	p := Policy{Targets: []Target{{Name: "api", Inputs: []string{"vendor/**/*.go", "go.mod"}, Command: []string{"go", "build"}, Product: "api"}}}
	tree := func(mode, pin, otherPin string) []TreeFile {
		return []TreeFile{
			{Path: "go.mod", Mode: "100644", Blob: blob1},
			{Path: "vendor", Mode: mode, Blob: pin},
			{Path: "tools", Mode: "160000", Blob: otherPin},
		}
	}
	sum := func(tr []TreeFile) Digest {
		t.Helper()
		d, err := Digests(repoA, p, tr)
		if err != nil {
			t.Fatal(err)
		}
		return d["api"]
	}
	base := sum(tree("160000", blob1, blob1))
	if base.Files != 2 {
		t.Fatalf("files = %d, want go.mod and the vendor gitlink", base.Files)
	}
	if sum(tree("160000", blob2, blob1)) == base {
		t.Error("moving the vendor submodule pin left the digest unchanged")
	}
	if sum(tree("120000", blob1, blob1)) == base {
		t.Error("vendor turning into a symlink left the digest unchanged")
	}
	if sum(tree("120000", blob1, blob1)) == sum(tree("120000", blob2, blob1)) {
		t.Error("retargeting the vendor symlink left the digest unchanged")
	}
	if sum(tree("160000", blob1, blob2)) != base {
		t.Error("a submodule no glob reaches moved the digest")
	}
}

func TestValidateRefuses(t *testing.T) {
	ok := Target{Name: "a", Inputs: []string{"**"}, Command: []string{"make"}, Product: "out"}
	with := func(f func(*Target)) Policy {
		t := ok
		t.Inputs = append([]string(nil), ok.Inputs...)
		f(&t)
		return Policy{Targets: []Target{t}}
	}
	cases := map[string]Policy{
		"no targets":        {},
		"bad name":          with(func(t *Target) { t.Name = "A" }),
		"no inputs":         with(func(t *Target) { t.Inputs = nil }),
		"bad glob":          with(func(t *Target) { t.Inputs = []string{"a/[b"} }),
		"absolute glob":     with(func(t *Target) { t.Inputs = []string{"/etc/**"} }),
		"dotdot glob":       with(func(t *Target) { t.Inputs = []string{"../x"} }),
		"newline glob":      with(func(t *Target) { t.Inputs = []string{"a\nb"} }),
		"no command":        with(func(t *Target) { t.Command = []string{""} }),
		"newline argument":  with(func(t *Target) { t.Command = []string{"make", "a\nb"} }),
		"absolute product":  with(func(t *Target) { t.Product = "/out" }),
		"escaping product":  with(func(t *Target) { t.Product = "../out" }),
		"unclean product":   with(func(t *Target) { t.Product = "dist/./out" }),
		"root product":      with(func(t *Target) { t.Product = "." }),
		"unknown depends":   with(func(t *Target) { t.Depends = []string{"b"} }),
		"self dependency":   with(func(t *Target) { t.Depends = []string{"a"} }),
		"duplicate targets": {Targets: []Target{ok, ok}},
	}
	for name, p := range cases {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cycle := Policy{Targets: []Target{
		{Name: "a", Inputs: []string{"**"}, Command: []string{"x"}, Product: "a", Depends: []string{"b"}},
		{Name: "b", Inputs: []string{"**"}, Command: []string{"x"}, Product: "b", Depends: []string{"a"}},
	}}
	if err := cycle.Validate(); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("cycle: %v", err)
	}
	if err := (Policy{Targets: []Target{ok}}).Validate(); err != nil {
		t.Errorf("valid policy refused: %v", err)
	}
}

func TestDigestsRefuses(t *testing.T) {
	p, tree := vectorPolicy()
	for name, c := range map[string]struct {
		repo string
		tree []TreeFile
	}{
		"url repository":   {"https://github.com/o/r", tree},
		"upper uuid":       {strings.ToUpper(repoA), tree},
		"duplicate path":   {repoA, append(append([]TreeFile(nil), tree...), tree[0])},
		"bad blob":         {repoA, []TreeFile{{Path: "go.mod", Mode: "100644", Blob: "main"}}},
		"nul path":         {repoA, []TreeFile{{Path: "a\x00b", Mode: "100644", Blob: blob1}}},
		"empty path":       {repoA, []TreeFile{{Path: "", Mode: "100644", Blob: blob1}}},
		"gitlink, bad sha": {repoA, []TreeFile{{Path: "sub", Mode: "160000", Blob: "xyz"}}},
		"no mode":          {repoA, []TreeFile{{Path: "go.mod", Blob: blob1}}},
		"tree mode":        {repoA, []TreeFile{{Path: "dir", Mode: "040000", Blob: blob1}}},
	} {
		if _, err := Digests(c.repo, p, c.tree); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Digests(repoA, p, append(tree, TreeFile{Path: "sub", Mode: "160000", Blob: blob1 + "000000000000000000000000"})); err != nil {
		t.Errorf("a SHA-256 object id refused: %v", err)
	}
}

func TestOrderPutsDependenciesFirst(t *testing.T) {
	p, _ := vectorPolicy()
	got, err := p.Order()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "lib" || got[1].Name != "app" {
		t.Fatalf("order %v, want lib then app", []string{got[0].Name, got[1].Name})
	}
}

// A run of ** segments against a path it does not match is linear, not a
// search over every way to split the path (Codex, #18092).
func TestMatchGlobIsNotExponential(t *testing.T) {
	pat := strings.Repeat("**/", 40) + "z"
	name := strings.TrimSuffix(strings.Repeat("a/", 40), "/")
	done := make(chan bool, 1)
	go func() { done <- MatchGlob(pat, name) }()
	select {
	case got := <-done:
		if got {
			t.Fatal("matched a path with no z")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MatchGlob took longer than 5s on 40 ** segments")
	}
	if !MatchGlob(pat, name+"/z") {
		t.Fatal("did not match the path that ends in z")
	}
}

// The committed blob's sha256 is folded into the digest when a target's
// regular files carry it (v3), spelled out byte for byte; changing one moves the
// digest, and some-but-not-all is refused.
func TestTreeSHA256IsPartOfTheDigest(t *testing.T) {
	p, tree := vectorPolicy()
	base, err := Digests(repoA, p, tree)
	if err != nil {
		t.Fatal(err)
	}
	with := slices.Clone(tree)
	for i := range with {
		with[i].SHA256 = sum(with[i].Path)
	}
	got, err := Digests(repoA, p, with)
	if err != nil {
		t.Fatal(err)
	}
	lib := sum("cilock-build-inputs/v3\nrepository " + repoA + "\ntarget lib\ninputs 1\nlib/*.go\n" +
		"command 2\nmake\nlib\nproduct dist/lib.a\n" +
		"files 1\nlib/a.go\x00100644 " + blob3 + " " + sum("lib/a.go") + "\ndepends 0\n")
	if got["lib"].Sum != lib {
		t.Errorf("lib v3 = %s, want %s", got["lib"].Sum, lib)
	}
	if got["lib"].Sum == base["lib"].Sum || got["app"].Sum == base["app"].Sum {
		t.Error("supplying sha256 left a digest where v2 had it")
	}
	moved := slices.Clone(with)
	for i := range moved {
		if moved[i].Path == "lib/a.go" {
			moved[i].SHA256 = sum("other bytes")
		}
	}
	other, err := Digests(repoA, p, moved)
	if err != nil {
		t.Fatal(err)
	}
	if other["lib"].Sum == got["lib"].Sum {
		t.Error("another sha256 for a covered file did not move the digest")
	}
	// An uncovered file's sha256 is not part of any digest.
	moved2 := slices.Clone(with)
	for i := range moved2 {
		if moved2[i].Path == "README.md" {
			moved2[i].SHA256 = ""
		}
	}
	if d, err := Digests(repoA, p, moved2); err != nil || d["lib"] != got["lib"] || d["app"] != got["app"] {
		t.Errorf("an uncovered file's missing sha256 moved a digest or failed: %v %+v", err, d)
	}
	mixed := slices.Clone(with)
	for i := range mixed {
		if mixed[i].Path == "go.mod" { // app binds go.mod and cmd/main.go
			mixed[i].SHA256 = ""
		}
	}
	if _, err := Digests(repoA, p, mixed); err == nil {
		t.Error("a target with only some of its regular files hashed was accepted")
	}
}

func TestValidateTreeSHA256(t *testing.T) {
	ok := TreeFile{Path: "a.go", Mode: "100644", Blob: blob1, SHA256: sum("a")}
	if err := ValidateTree([]TreeFile{ok}); err != nil {
		t.Fatalf("a regular file with a sha256: %v", err)
	}
	for name, f := range map[string]TreeFile{
		"upper case": {Path: "a", Mode: "100644", Blob: blob1, SHA256: strings.ToUpper(sum("a"))},
		"too short":  {Path: "a", Mode: "100644", Blob: blob1, SHA256: "ab"},
		"a symlink":  {Path: "a", Mode: "120000", Blob: blob1, SHA256: sum("a")},
		"a gitlink":  {Path: "a", Mode: "160000", Blob: blob1, SHA256: sum("a")},
	} {
		if err := ValidateTree([]TreeFile{f}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
