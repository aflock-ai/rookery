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

package gitchanges

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// roundTrip encodes base against head and walks the result with only the head
// trees the encoder says it needs: the verifier's whole view.
func roundTrip(t *testing.T, r *repo, a, b string) ([]Change, *Built) {
	t.Helper()
	built, err := Encode(r, r.tree(a), r.tree(b))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Walk(built.Delta, r.tree(a), r.tree(b), heads(t, r, built))
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if !reflect.DeepEqual(got, built.Changes) {
		t.Fatalf("encoder and verifier disagree:\n%v\n%v", got, built.Changes)
	}
	return got, built
}

func (r *repo) path(p string) string { return filepath.Join(r.dir, p) }

// edit runs fn on the work tree, then commits whatever it did.
func (r *repo) edit(msg string, fn func()) string {
	r.t.Helper()
	fn()
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", msg)
	return strings.TrimSpace(r.git("rev-parse", "HEAD"))
}

func TestEqualsGitDiffTree(t *testing.T) {
	r := newRepo(t)
	r.commit("base", map[string]*string{
		"auth/x": s("v0\n"), "auth/y": s("y\n"), "docs/a.md": s("a\n"), "src/main.go": s("m\n"),
		"src/lib/l.go": s("l\n"), "README": s("r\n"), "gone/deep/er/f": s("f\n"), "swap": s("file\n"),
		"d2f/inner": s("i\n"), "mv/old": s("same content\n"),
	})
	subRepo := func() { // a nested repository: git add records it as a gitlink
		_ = os.MkdirAll(r.path("sub"), 0o755)
		if _, err := os.Stat(r.path("sub/.git")); err != nil {
			r.git("-C", "sub", "init", "-q", "-b", "main")
		}
		w := fmt.Sprint(rand.Int())
		_ = os.WriteFile(r.path("sub/f"), []byte(w), 0o644)
		r.git("-C", "sub", "add", "-A")
		r.git("-C", "sub", "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "--allow-empty", "-m", w)
	}
	base := r.edit("link and gitlink", func() {
		if err := os.Symlink("README", r.path("link")); err != nil {
			t.Fatal(err)
		}
		subRepo()
	})
	write := func(p, c string) {
		_ = os.MkdirAll(filepath.Dir(r.path(p)), 0o755)
		if err := os.WriteFile(r.path(p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rm := func(p string) { _ = os.RemoveAll(r.path(p)) }
	cases := map[string]func(){
		"empty":           func() {},
		"modify":          func() { write("auth/x", "v1\n") },
		"add deep":        func() { write("new/a/b/c/d", "n\n") },
		"delete dir":      func() { rm("gone") },
		"delete file":     func() { rm("docs/a.md") },
		"dir to file":     func() { rm("d2f"); write("d2f", "now a file\n") },
		"file to dir":     func() { rm("swap"); write("swap/in/side", "x\n") },
		"rename":          func() { rm("mv/old"); write("mv/new", "same content\n") },
		"mode change":     func() { _ = os.Chmod(r.path("README"), 0o755) },
		"to symlink":      func() { rm("README"); _ = os.Symlink("auth/x", r.path("README")) },
		"link to file":    func() { rm("link"); write("link", "plain\n") },
		"gitlink moves":   subRepo,
		"gitlink removed": func() { rm("sub") },
		"gitlink to file": func() { rm("sub"); write("sub", "now a file\n") },
		"revert shape":    func() { write("auth/x", "v0\n"); write("docs/a.md", "a2\n") },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			r.git("checkout", "-q", "-B", "work", base)
			r.edit(name, fn)
			got, _ := roundTrip(t, r, base, "work")
			if want := r.oracle(base, "work"); !reflect.DeepEqual(plain(got), want) {
				t.Fatalf("got %v want %v", plain(got), want)
			}
		})
	}
}

// TestRandomRepositoriesEqualGitDiffTree is the property: for repositories
// built from random edits, the proof lists exactly what git diff-tree lists.
func TestRandomRepositoriesEqualGitDiffTree(t *testing.T) {
	rng := rand.New(rand.NewSource(17104))
	names := []string{"a", "b", "c", "a.b", "a-b", "z"}
	for i := 0; i < 25; i++ {
		r := newRepo(t)
		step := func(msg string) string {
			return r.edit(msg, func() {
				for j := 0; j < 1+rng.Intn(8); j++ {
					p := names[rng.Intn(len(names))]
					for d := rng.Intn(3); d > 0; d-- {
						p += "/" + names[rng.Intn(len(names))]
					}
					// A path may be a file in one edit and a directory in the next.
					if rng.Intn(4) == 0 {
						_ = os.RemoveAll(r.path(p))
						continue
					}
					if os.MkdirAll(filepath.Dir(r.path(p)), 0o755) != nil {
						continue
					}
					_ = os.RemoveAll(r.path(p))
					_ = os.WriteFile(r.path(p), []byte(fmt.Sprintf("c%d\n", rng.Intn(4))), 0o644)
				}
			})
		}
		a, b := step("a"), step("b")
		got, _ := roundTrip(t, r, a, b)
		if want := r.oracle(a, b); !reflect.DeepEqual(plain(got), want) {
			t.Fatalf("repo %d: got %v want %v", i, plain(got), want)
		}
	}
}

// The design document's worked example (section 12): the revert push is 108
// delta bytes. Pinning the bytes pins the encoding.
func TestWorkedExampleDeltaBytes(t *testing.T) {
	r := newRepo(t)
	r.commit("B0", map[string]*string{"auth/x": s("v0\n"), "auth/y": s("y\n"), "docs/a.md": s("a\n"), "src/main.go": s("m\n"), "src/lib/l.go": s("l\n"), "README": s("r\n")})
	m := r.commit("M", map[string]*string{"auth/x": s("v1\n")})
	c := r.commit("C", map[string]*string{"auth/x": s("v0\n"), "docs/a.md": s("a2\n")})
	if got := r.tree(m).String()[:8] + " " + r.tree(c).String()[:8]; got != "2a905eca e5a8ba43" {
		t.Fatalf("fixture drifted from the document: %s", got)
	}
	got, built := roundTrip(t, r, m, c)
	const want = "AgMEYXV0aAQq55pV/WQtVvO6uMFu/GDj7qy2tQMEZG9jcwQZFqCD36Fjz2ycCkF5WbsVv9nw8wEDAXgAYmeZ8PhTJqjB/FIttYTobN/M1R8BAwRhLm1kAHiYGSJhOyr7YCUEL/a9h4rBmU6F"
	if enc := base64.StdEncoding.EncodeToString(built.Delta); enc != want || len(built.Delta) != 108 {
		t.Fatalf("delta %d bytes: %s", len(built.Delta), enc)
	}
	if !reflect.DeepEqual(plain(got), []string{"M auth/x", "M docs/a.md"}) {
		t.Fatalf("got %v", got)
	}
}

func TestDeleteOnlyPushNeedsOnlyTheRootTree(t *testing.T) {
	r := newRepo(t)
	a := r.commit("a", map[string]*string{"docs/a.md": s("a\n"), "src/m": s("m\n")})
	b := r.commit("b", map[string]*string{"docs": nil})
	got, built := roundTrip(t, r, a, b)
	if !reflect.DeepEqual(plain(got), []string{"D docs/a.md"}) || len(built.HeadTrees) != 1 {
		t.Fatalf("got %v needing %d head trees", got, len(built.HeadTrees))
	}
}

func TestEmptyChangeIsCompleteAndEmpty(t *testing.T) {
	r := newRepo(t)
	a := r.commit("a", map[string]*string{"f": s("1\n")})
	got, built := roundTrip(t, r, a, a)
	if len(got) != 0 || len(built.Delta) != 0 {
		t.Fatalf("got %v, %d delta bytes", got, len(built.Delta))
	}
	// Equal trees take an empty delta: surplus bytes are refused.
	_, err := Walk([]byte{0}, r.tree(a), r.tree(a), heads(t, r, built))
	wantReason(t, err, ReasonDeltaMismatch)
}

func TestRenamePairingIsDeterministic(t *testing.T) {
	r := newRepo(t)
	a := r.commit("a", map[string]*string{"x/1": s("same\n"), "x/2": s("same\n"), "k": s("keep\n")})
	b := r.commit("b", map[string]*string{"x/1": nil, "x/2": nil, "y/1": s("same\n"), "y/2": s("same\n"), "y/3": s("same\n")})
	got, _ := roundTrip(t, r, a, b)
	summary := make([]string, 0, len(got))
	for _, c := range got {
		summary = append(summary, c.Status+":"+c.OldPath+">"+c.Path)
	}
	want := []string{"R:x/1>y/1", "R:x/2>y/2", "A:>y/3"}
	if !reflect.DeepEqual(summary, want) {
		t.Fatalf("got %v want %v", summary, want)
	}
}

// --- attacks: every one ends incomplete, none ends in a shorter list ---

func attackFixture(t *testing.T) (*repo, OID, OID, *Built) {
	r := newRepo(t)
	a := r.commit("a", map[string]*string{"auth/x": s("v1\n"), "docs/a.md": s("a\n"), "src/m": s("m\n")})
	b := r.commit("b", map[string]*string{"auth/x": s("v0\n"), "docs/a.md": s("a2\n")})
	built, err := Encode(r, r.tree(a), r.tree(b))
	if err != nil {
		t.Fatal(err)
	}
	return r, r.tree(a), r.tree(b), built
}

func TestOmittedHeadTreeIsIncomplete(t *testing.T) {
	r, a, b, built := attackFixture(t)
	for drop := range built.HeadTrees {
		kept := &Built{}
		for i, id := range built.HeadTrees {
			if i != drop {
				kept.HeadTrees = append(kept.HeadTrees, id)
			}
		}
		_, err := Walk(built.Delta, a, b, heads(t, r, kept))
		wantReason(t, err, ReasonHeadTreeMiss)
	}
}

func TestOmittedOrTruncatedDeltaIsIncomplete(t *testing.T) {
	r, a, b, built := attackFixture(t)
	h := heads(t, r, built)
	for cut := 0; cut < len(built.Delta); cut++ {
		if _, err := Walk(built.Delta[:cut], a, b, h); err == nil {
			t.Fatalf("a delta cut to %d of %d bytes was accepted", cut, len(built.Delta))
		}
	}
	_, err := Walk(append(append([]byte{}, built.Delta...), 0), a, b, h)
	wantReason(t, err, ReasonDeltaMismatch)
}

func TestForgedDeltaRejected(t *testing.T) {
	r, a, b, built := attackFixture(t)
	h := heads(t, r, built)
	for i := range built.Delta {
		for bit := 0; bit < 8; bit++ {
			d := append([]byte{}, built.Delta...)
			d[i] ^= 1 << bit
			if got, err := Walk(d, a, b, h); err == nil {
				t.Fatalf("delta with byte %d bit %d flipped was accepted: %v", i, bit, got)
			}
		}
	}
}

func TestForgedTreeIsStoredUnderItsOwnID(t *testing.T) {
	// A tree built elsewhere hashes to its own id, so the walk finds nothing
	// under the id it asks for.
	_, a, b, built := attackFixture(t)
	other := newRepo(t)
	other.commit("o", map[string]*string{"auth/x": s("forged\n")})
	forged, _ := other.Tree(other.tree("HEAD"))
	h, err := LoadHeadTrees([][]byte{forged})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Walk(built.Delta, a, b, h)
	wantReason(t, err, ReasonHeadTreeMiss)
}

func TestMalformedDeltaGrammar(t *testing.T) {
	m := memTrees{}
	blob1, blob2 := OID{1}, OID{2}
	headRaw := rawEntry("100644", "f", blob2)
	head := m.add(t, headRaw)
	base := m.add(t, rawEntry("100644", "f", blob1))
	hs, err := LoadHeadTrees([][]byte{headRaw})
	if err != nil {
		t.Fatal(err)
	}
	set := func(name string, id OID) []byte {
		return append(append([]byte{3, byte(len(name))}, name...), append([]byte{0}, id[:]...)...)
	}
	if _, err := Walk(append([]byte{1}, set("f", blob1)...), base, head, hs); err != nil {
		t.Fatalf("control delta refused: %v", err)
	}
	cases := map[string][]byte{
		"set equal to head":   append([]byte{1}, set("f", blob2)...),
		"add of present":      append([]byte{1, 1, 1, 'f', 0}, blob1[:]...),
		"del of absent":       {1, 2, 1, 'g'},
		"set of absent":       append([]byte{1}, set("g", blob1)...),
		"unsorted ops":        bytes.Join([][]byte{{2}, set("f", blob1), set("a", blob1)}, nil),
		"duplicate ops":       bytes.Join([][]byte{{2}, set("f", blob1), set("f", blob1)}, nil),
		"unknown op":          {1, 9, 1, 'f'},
		"unknown mode":        append([]byte{1, 3, 1, 'f', 9}, blob1[:]...),
		"non-canonical count": append([]byte{0x81, 0x00}, set("f", blob1)...),
		"whole tree for pair": {0, 0},
		"dotgit name":         append([]byte{1, 3, 4, '.', 'G', 'I', 'T', 0}, blob1[:]...),
	}
	for name, d := range cases {
		if _, err := Walk(d, base, head, hs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTreeGrammarIsStrict(t *testing.T) {
	id := OID{7}
	bad := map[string][]byte{
		"zero padded tree mode": rawEntry("040000", "auth", id),
		"unknown mode":          rawEntry("100600", "f", id),
		"dot git":               rawEntry("100644", ".git", id),
		"dot git any case":      rawEntry("100644", ".GiT", id),
		"dot":                   rawEntry("100644", ".", id),
		"dotdot":                rawEntry("100644", "..", id),
		"empty name":            rawEntry("100644", "", id),
		"slash in name":         rawEntry("100644", "a/b", id),
		"duplicate":             append(rawEntry("100644", "a", id), rawEntry("100644", "a", id)...),
		"unsorted":              append(rawEntry("100644", "b", id), rawEntry("100644", "a", id)...),
		"file and dir same name": bytes.Join([][]byte{rawEntry("100644", "a", id),
			rawEntry("100644", "a-b", id), rawEntry("40000", "a", id)}, nil),
		"truncated oid": rawEntry("100644", "f", id)[:30],
		"no mode":       []byte("noSpace"),
	}
	for name, raw := range bad {
		if _, err := ParseTree(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Git's own order puts directory "a" after file "a-b"; that is valid.
	ok := bytes.Join([][]byte{rawEntry("100644", "a-b", id), rawEntry("40000", "a", id)}, nil)
	if _, err := ParseTree(ok); err != nil {
		t.Fatalf("git order refused: %v", err)
	}
}

func TestExpansionBombIsTooLarge(t *testing.T) {
	m := memTrees{}
	var files []byte
	for i := 0; i < 1000; i++ {
		files = append(files, rawEntry("100644", fmt.Sprintf("f%04d", i), OID{byte(i), byte(i >> 8), 1})...)
	}
	shared := m.add(t, files)
	var root []byte
	for i := 0; i < 2100; i++ {
		root = append(root, rawEntry("40000", fmt.Sprintf("d%04d", i), shared)...)
	}
	_, err := Encode(m, m.add(t, nil), m.add(t, root))
	wantReason(t, err, ReasonTooLarge)
}

func TestTreeHashIsCollisionDetectingAndMatchesGit(t *testing.T) {
	r := newRepo(t)
	r.commit("a", map[string]*string{"f": s("1\n"), "d/g": s("2\n")})
	raw, _ := r.Tree(r.tree("HEAD"))
	if id, err := HashTree(raw); err != nil || id != r.tree("HEAD") {
		t.Fatalf("hash %v %v, git says %s", id, err, r.tree("HEAD"))
	}
}

// A small DAG deleted whole: one shared subtree under thousands of names. The
// encoder must refuse while encoding, not after it built the delta.
func TestDeletionSideExpansionIsTooLargeWhileEncoding(t *testing.T) {
	m := memTrees{}
	var files []byte
	for i := 0; i < 1000; i++ {
		files = append(files, rawEntry("100644", fmt.Sprintf("f%04d", i), OID{byte(i), byte(i >> 8), 1})...)
	}
	shared := m.add(t, files)
	var mid []byte
	for i := 0; i < 1000; i++ {
		mid = append(mid, rawEntry("40000", fmt.Sprintf("m%04d", i), shared)...)
	}
	midID := m.add(t, mid)
	var root []byte
	for i := 0; i < 1000; i++ {
		root = append(root, rawEntry("40000", fmt.Sprintf("d%04d", i), midID)...)
	}
	// 10^9 files below one tiny DAG, deleted.
	_, err := Encode(m, m.add(t, root), m.add(t, nil))
	wantReason(t, err, ReasonTooLarge)
}

// A wide directory repeated under many names with one changed leaf each: the
// delta is tiny and the walk still copies and hashes every head entry. The
// encoder's budget is lifted so the walk's own budget is what refuses.
func TestSharedWideSubtreeIsChargedByTheWalk(t *testing.T) {
	m := memTrees{}
	const dirs, width = 2100, 1000
	var baseRoot, headRoot []byte
	for d := 0; d < dirs; d++ {
		var baseDir, headDir []byte
		for i := 0; i < width; i++ {
			name := fmt.Sprintf("f%04d", i)
			baseDir = append(baseDir, rawEntry("100644", name, OID{byte(i), byte(i >> 8), 1})...)
			id := OID{byte(i), byte(i >> 8), 1}
			if i == 0 {
				id = OID{byte(d), byte(d >> 8), 2} // the one changed leaf, distinct per directory
			}
			headDir = append(headDir, rawEntry("100644", name, id)...)
		}
		name := fmt.Sprintf("d%04d", d)
		baseRoot = append(baseRoot, rawEntry("40000", name, m.add(t, baseDir))...)
		headRoot = append(headRoot, rawEntry("40000", name, m.add(t, headDir))...)
	}
	base, head := m.add(t, baseRoot), m.add(t, headRoot)
	_, err := Encode(m, base, head)
	wantReason(t, err, ReasonTooLarge)
	built, err := encodeWith(m, base, head, 1<<30)
	if err == nil {
		_, err = Walk(built.Delta, base, head, heads(t, m, built))
	}
	wantReason(t, err, ReasonTooLarge)
}

// The loaded trees are the bytes that were hashed, whatever the caller does
// with its buffer afterwards.
func TestLoadHeadTreesCopiesTheCallersBuffer(t *testing.T) {
	m := memTrees{}
	raw := rawEntry("100644", "f", OID{1})
	id := m.add(t, raw)
	h, err := LoadHeadTrees([][]byte{raw})
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		raw[i] = 'x'
	}
	got, err := h.tree(id)
	if err != nil || len(got) != 1 || got[0].Name != "f" {
		t.Fatalf("%v %v", got, err)
	}
}

// Directories with long unchanged names, one subtree repeated under many
// parents: the entry count stays small while every visit re-serializes and
// re-hashes the long names. The byte-work budget is what refuses.
func TestRepeatedSubtreeWithLongNamesIsChargedByBytes(t *testing.T) {
	m := memTrees{}
	long := strings.Repeat("n", 4000)
	var baseDir, headDir []byte
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("%s%04d", long[:3990], i)
		baseDir = append(baseDir, rawEntry("100644", name, OID{byte(i), byte(i >> 8), 1})...)
		id := OID{byte(i), byte(i >> 8), 1}
		if i == 0 {
			id = OID{9, 9, 9}
		}
		headDir = append(headDir, rawEntry("100644", name, id)...)
	}
	b, h := m.add(t, baseDir), m.add(t, headDir)
	var baseRoot, headRoot []byte
	for d := 0; d < 300; d++ {
		name := fmt.Sprintf("d%04d", d)
		baseRoot = append(baseRoot, rawEntry("40000", name, b)...)
		headRoot = append(headRoot, rawEntry("40000", name, h)...)
	}
	base, head := m.add(t, baseRoot), m.add(t, headRoot)
	built, err := encodeWith(m, base, head, 1<<30)
	if err == nil {
		_, err = Walk(built.Delta, base, head, heads(t, m, built))
	}
	wantReason(t, err, ReasonTooLarge)
}

func TestAnUnboundedNameIsMalformed(t *testing.T) {
	_, err := ParseTree(rawEntry("100644", strings.Repeat("n", MaxPath+1), OID{1}))
	wantReason(t, err, ReasonObjectMalform)
	if _, err := ParseTree(rawEntry("100644", strings.Repeat("n", MaxPath), OID{1})); err != nil {
		t.Fatalf("a name at the path limit is a name: %v", err)
	}
}

func TestOversizedHeadTreesAreRefusedBeforeHashing(t *testing.T) {
	big := make([]byte, MaxHashBytes/2+1)
	_, err := LoadHeadTrees([][]byte{big, big})
	wantReason(t, err, ReasonTooLarge)
}
