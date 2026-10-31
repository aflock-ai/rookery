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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection/detectiontest"
)

// The Cursor marketplace incident (2026-10-29) shape, rebuilt from synthetic
// bytes: a 66-line loader prepended to dist/extension.js of
// anthropic.claude-code 2.1.312 darwin-arm64, and a 2.1.313 build that never
// existed upstream. No real extension bytes, no real payload.

const (
	claudeID  = "anthropic.claude-code"
	cleanDir  = "anthropic.claude-code-2.1.312-darwin-arm64"
	bogusDir  = "anthropic.claude-code-2.1.313-darwin-arm64"
	otherDir  = "example.other-1.0.0"
	cursorExt = ".cursor/extensions"
)

func claudeFiles(version string) map[string]string {
	return map[string]string{
		"package.json":      fmt.Sprintf(`{"publisher":"Anthropic","name":"claude-code","version":%q}`, version),
		"dist/extension.js": strings.Repeat("/* synthetic bundle */\n", 50),
		"resources/a.svg":   "<svg/>",
	}
}

func syntheticLoader() string {
	var b strings.Builder
	for i := 1; i <= 66; i++ {
		fmt.Fprintf(&b, "/* synthetic loader line %d */\n", i)
	}
	return b.String()
}

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func inventoryOf(t *testing.T, home string) *Attestor {
	t.Helper()
	a := New()
	a.inventory(home)
	assertNoAbsolutePathInGaps(t, a, home)
	return a
}

// absPath matches a POSIX or Windows absolute path anywhere in a reason.
var absPath = regexp.MustCompile(`(?:^|[\s:("'=])(?:/|[A-Za-z]:[\\/])`)

// assertNoAbsolutePathInGaps holds the signed predicate free of the home
// directory and so of the username: a gap reason names what failed, and the
// gap's Path already names where, home-relative.
func assertNoAbsolutePathInGaps(t *testing.T, a *Attestor, home string) {
	t.Helper()
	for _, g := range a.Gaps {
		if absPath.MatchString(g.Reason) || (home != "" && strings.Contains(g.Reason, home)) {
			t.Errorf("gap reason carries an absolute path: %+v", g)
		}
	}
}

func TestDetectorYAMLParses(t *testing.T) {
	detectiontest.AssertParses(t, Name, detectorYAML)
}

func hasGap(a *Attestor, sub string) bool {
	for _, g := range a.Gaps {
		if strings.Contains(g.Path+" "+g.Reason, sub) {
			return true
		}
	}
	return false
}

func TestInventoryRecordsIdentityAndPerFileDigests(t *testing.T) {
	home := t.TempDir()
	ext := filepath.Join(home, cursorExt, cleanDir)
	writeTree(t, ext, claudeFiles("2.1.312"))
	writeTree(t, filepath.Join(home, cursorExt), map[string]string{"extensions.json": `[{"identifier":{"id":"anthropic.claude-code"},"version":"2.1.312",
	  "location":{"$mid":1,"path":"/Users/x/.cursor/extensions/` + cleanDir + `","scheme":"file"},
	  "metadata":{"source":"gallery","targetPlatform":"darwin-arm64"}}]`})

	a := inventoryOf(t, home)
	if len(a.Gaps) != 0 {
		t.Fatalf("unexpected gaps: %+v", a.Gaps)
	}
	if len(a.Roots) != len(editorRoots) {
		t.Fatalf("roots: %d, want one per editor (%d)", len(a.Roots), len(editorRoots))
	}
	if len(a.Extensions) != 1 {
		t.Fatalf("extensions: %+v", a.Extensions)
	}
	e := a.Extensions[0]
	if e.Editor != "cursor" || e.ID != claudeID || e.Version != "2.1.312" || e.TargetPlatform != "darwin-arm64" ||
		!e.Listed || e.Source != "gallery" || !e.Complete {
		t.Errorf("extension: %+v", e)
	}
	want := claudeFiles("2.1.312")
	if len(e.Files) != len(want) {
		t.Fatalf("files: %+v", e.Files)
	}
	for _, f := range e.Files {
		if f.SHA256 != sha(want[f.Path]) || f.Size != int64(len(want[f.Path])) {
			t.Errorf("%s: sha256 %s size %d", f.Path, f.SHA256, f.Size)
		}
	}
	for _, r := range a.Roots {
		if r.Editor == "cursor" && (r.Path != "~/.cursor/extensions" || !r.Present || r.Files["extensions.json"] == "") {
			t.Errorf("cursor root: %+v", r)
		}
		if strings.Contains(r.Path, home) {
			t.Errorf("root path leaks the home dir: %s", r.Path)
		}
	}
	subj := a.Subjects()
	key := "editor-extension:cursor:anthropic.claude-code@2.1.312+darwin-arm64"
	if got := subj[key][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != e.TreeSHA256 || got == "" {
		t.Errorf("subject %s = %q, want tree digest %q (all: %v)", key, got, e.TreeSHA256, subj)
	}
}

func TestTreeDigestIsDeterministicAndContentBound(t *testing.T) {
	h1, h2 := t.TempDir(), t.TempDir()
	writeTree(t, filepath.Join(h1, cursorExt, cleanDir), claudeFiles("2.1.312"))
	writeTree(t, filepath.Join(h2, cursorExt, cleanDir), claudeFiles("2.1.312"))
	a, b := inventoryOf(t, h1).Extensions[0], inventoryOf(t, h2).Extensions[0]
	if a.TreeSHA256 != b.TreeSHA256 {
		t.Fatal("same tree under two homes gave two digests")
	}
	f := claudeFiles("2.1.312")
	f["dist/extension.js"] = syntheticLoader() + f["dist/extension.js"]
	writeTree(t, filepath.Join(h2, cursorExt, cleanDir), f)
	if inventoryOf(t, h2).Extensions[0].TreeSHA256 == a.TreeSHA256 {
		t.Fatal("prepended loader did not change the tree digest")
	}
}

func TestCapsRecordGapsAndMarkIncomplete(t *testing.T) {
	home := t.TempDir()
	writeTree(t, filepath.Join(home, cursorExt, cleanDir), claudeFiles("2.1.312"))
	writeTree(t, filepath.Join(home, cursorExt, otherDir), map[string]string{"package.json": `{"publisher":"example","name":"other","version":"1.0.0"}`})

	for name, lim := range map[string]Limits{
		"files":   {MaxFiles: 2, MaxBytes: 1 << 20, MaxEntries: 100},
		"bytes":   {MaxFiles: 100, MaxBytes: 64, MaxEntries: 100},
		"entries": {MaxFiles: 100, MaxBytes: 1 << 20, MaxEntries: 2},
	} {
		t.Run(name, func(t *testing.T) {
			a := New()
			a.Limits = lim
			a.inventory(home)
			if !hasGap(a, "cap") {
				t.Fatalf("no cap gap: %+v", a.Gaps)
			}
			incomplete := 0
			for _, e := range a.Extensions {
				if !e.Complete {
					incomplete++
				}
			}
			if incomplete == 0 {
				t.Errorf("cap hit but every extension claims complete")
			}
		})
	}
}

func TestUnreadableAndSymlinkAreRecorded(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	home := t.TempDir()
	ext := filepath.Join(home, cursorExt, cleanDir)
	writeTree(t, ext, claudeFiles("2.1.312"))
	locked := filepath.Join(ext, "dist", "extension.js")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	if err := os.Symlink("../package.json", filepath.Join(ext, "resources", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ext, filepath.Join(home, cursorExt, "linked-ext")); err != nil {
		t.Fatal(err)
	}

	a := inventoryOf(t, home)
	if !hasGap(a, "dist/extension.js unreadable") {
		t.Errorf("unreadable file not a gap: %+v", a.Gaps)
	}
	if !hasGap(a, "linked-ext symlinked entry not followed") {
		t.Errorf("symlinked extension dir not a gap: %+v", a.Gaps)
	}
	e := a.Extensions[0]
	if e.Complete {
		t.Error("extension with an unreadable file claims complete")
	}
	var link *File
	for i := range e.Files {
		if e.Files[i].Path == "resources/link" {
			link = &e.Files[i]
		}
	}
	if link == nil || link.Symlink != "../package.json" || link.SHA256 != "" {
		t.Errorf("symlink entry: %+v", link)
	}
}

func TestMissingIdentityIsAGap(t *testing.T) {
	home := t.TempDir()
	writeTree(t, filepath.Join(home, cursorExt, "mystery"), map[string]string{"x.js": "synthetic"})
	a := inventoryOf(t, home)
	if !hasGap(a, "mystery/package.json") {
		t.Errorf("no identity gap: %+v", a.Gaps)
	}
	if _, ok := a.Subjects()["editor-extension:cursor:dir:mystery"]; !ok {
		t.Errorf("identity-less extension has no subject: %v", a.Subjects())
	}
}

func TestUnparseableExtensionsJSONIsAGap(t *testing.T) {
	home := t.TempDir()
	writeTree(t, filepath.Join(home, cursorExt), map[string]string{"extensions.json": "{not json"})
	if a := inventoryOf(t, home); !hasGap(a, "extensions.json unparseable") {
		t.Errorf("no gap: %+v", a.Gaps)
	}
}

func TestAttestResolvesRelativeHomeAgainstWorkingDir(t *testing.T) {
	wd := t.TempDir()
	writeTree(t, filepath.Join(wd, "h", cursorExt, otherDir), map[string]string{"package.json": `{"publisher":"example","name":"other","version":"1.0.0"}`})
	t.Setenv(HomeEnv, "h")
	a := New()
	ctx, err := attestation.NewContext("test", []attestation.Attestor{a}, attestation.WithWorkingDir(wd))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Attest(ctx); err != nil {
		t.Fatal(err)
	}
	if len(a.Extensions) != 1 || a.Extensions[0].ID != "example.other" {
		t.Errorf("extensions: %+v", a.Extensions)
	}
}

// Review round 1 (PR #16262).

func TestTreeDigestIsUnambiguous(t *testing.T) {
	pairs := [][2][]File{
		{{{Path: "b  c", Symlink: "a"}}, {{Path: "c", Symlink: "a  b"}}},
		{{{Path: "x\n" + strings.Repeat("0", 64) + "  y", SHA256: strings.Repeat("1", 64)}}, {{Path: "x", SHA256: strings.Repeat("1", 64)}, {Path: "y", SHA256: strings.Repeat("0", 64)}}},
		{{{Path: "p", Symlink: strings.Repeat("2", 64)}}, {{Path: "p", SHA256: strings.Repeat("2", 64)}}},
	}
	for i, p := range pairs {
		if treeDigest(p[0]) == treeDigest(p[1]) {
			t.Errorf("pair %d: two different trees share a digest", i)
		}
	}
}

func TestOversizedFilesDoNotEachConsumeTheByteBudget(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{"package.json": `{"publisher":"example","name":"big","version":"1.0.0"}`}
	for i := 0; i < 8; i++ {
		files[fmt.Sprintf("dist/big%d.bin", i)] = strings.Repeat("x", 4096)
	}
	writeTree(t, filepath.Join(home, cursorExt, "example.big-1.0.0"), files)
	a := New()
	a.Limits = Limits{MaxFiles: 100, MaxBytes: 128, MaxEntries: 100}
	a.inventory(home)
	if a.bytesRead > a.Limits.MaxBytes+1 {
		t.Errorf("read %d bytes against a %d-byte cap", a.bytesRead, a.Limits.MaxBytes)
	}
	if !hasGap(a, "byte cap") || a.Extensions[0].Complete {
		t.Errorf("byte cap hit without a gap or with complete=true: %+v", a.Gaps)
	}
}

func TestEntryCapCountsDirectoriesAndRootEntries(t *testing.T) {
	deep := t.TempDir()
	p := filepath.Join(deep, cursorExt, "example.deep-1.0.0")
	for i := 0; i < 30; i++ {
		p = filepath.Join(p, "d")
	}
	if err := os.MkdirAll(p, 0o750); err != nil {
		t.Fatal(err)
	}
	a := New()
	a.Limits = Limits{MaxFiles: 100, MaxBytes: 1 << 20, MaxEntries: 10}
	a.inventory(deep)
	if !hasGap(a, "entry cap") || a.Extensions[0].Complete {
		t.Errorf("30 nested dirs under a 10-entry cap: gaps %+v", a.Gaps)
	}

	wide := t.TempDir()
	for i := 0; i < 30; i++ {
		if err := os.MkdirAll(filepath.Join(wide, cursorExt, fmt.Sprintf("example.e%02d-1.0.0", i)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	a = New()
	a.Limits = Limits{MaxFiles: 100, MaxBytes: 1 << 20, MaxEntries: 10}
	a.inventory(wide)
	if !hasGap(a, "entry cap") || len(a.Extensions) > 10 {
		t.Errorf("30 root entries under a 10-entry cap: %d extensions, gaps %+v", len(a.Extensions), a.Gaps)
	}
}

func TestEmptyExtensionsJSONIsAGap(t *testing.T) {
	home := t.TempDir()
	writeTree(t, filepath.Join(home, cursorExt), map[string]string{"extensions.json": ""})
	if a := inventoryOf(t, home); !hasGap(a, "extensions.json unparseable") {
		t.Errorf("empty extensions.json recorded no gap: %+v", a.Gaps)
	}
}

// Review round 2 (PR #16262).

func inventoryJSON(t *testing.T, a *Attestor) string {
	t.Helper()
	b, err := json.Marshal(struct {
		E []Extension
		G []Gap
	}{a.Extensions, a.Gaps})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEntryCapDropsAPartialListingWhole(t *testing.T) {
	home := t.TempDir()
	for i := 0; i < 5; i++ {
		writeTree(t, filepath.Join(home, cursorExt, fmt.Sprintf("example.e%d-1.0.0", i)), map[string]string{"package.json": "{}"})
	}
	a := New()
	a.Limits = Limits{MaxFiles: 100, MaxBytes: 1 << 20, MaxEntries: 3}
	a.inventory(home)
	if len(a.Extensions) != 0 {
		t.Errorf("a listing cut by the entry cap kept %d filesystem-ordered entries: %+v", len(a.Extensions), a.Extensions)
	}
	if !hasGap(a, "entry cap") {
		t.Errorf("no entry cap gap: %+v", a.Gaps)
	}
}

func TestCappedInventoryIsIndependentOfCreationOrder(t *testing.T) {
	names := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		names = append(names, fmt.Sprintf("dist/f%02d.js", i))
	}
	build := func(order []string) string {
		home := t.TempDir()
		ext := filepath.Join(home, cursorExt, otherDir)
		for _, n := range order {
			writeTree(t, ext, map[string]string{n: "synthetic " + n})
		}
		writeTree(t, ext, map[string]string{"package.json": `{"publisher":"example","name":"other","version":"1.0.0"}`})
		a := New()
		a.Limits = Limits{MaxFiles: 4, MaxBytes: 1 << 20, MaxEntries: 100}
		a.inventory(home)
		return inventoryJSON(t, a)
	}
	rev := make([]string, len(names))
	for i, n := range names {
		rev[len(names)-1-i] = n
	}
	if fwd, back := build(names), build(rev); fwd != back {
		t.Errorf("same tree, two creation orders, two inventories:\n%s\n%s", fwd, back)
	}
}

func TestFileCapTakesFilesInPathOrder(t *testing.T) {
	home := t.TempDir()
	ext := filepath.Join(home, cursorExt, otherDir)
	for i := 9; i >= 0; i-- {
		writeTree(t, ext, map[string]string{fmt.Sprintf("f%02d", i): "x"})
	}
	a := New()
	a.Limits = Limits{MaxFiles: 3, MaxBytes: 1 << 20, MaxEntries: 100}
	a.inventory(home)
	got := make([]string, 0, len(a.Extensions[0].Files))
	for _, f := range a.Extensions[0].Files {
		got = append(got, f.Path)
	}
	if strings.Join(got, ",") != "f00,f01,f02" {
		t.Errorf("file cap kept %v, want the first three in path order", got)
	}
}

func TestEntrySwappedForSymlinkBeforeOpenIsAGap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX symlinks")
	}
	// Each link stays inside the directory handle the open is anchored to,
	// which os.Root would follow; the identity check is what refuses it.
	for _, tc := range []struct{ name, swap, link string }{
		{"file", "dist/extension.js", "x.js"},
		{"dir", "resources", "decoy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			ext := filepath.Join(home, cursorExt, cleanDir)
			writeTree(t, ext, claudeFiles("2.1.312"))
			writeTree(t, ext, map[string]string{"dist/x.js": "decoy", "decoy/x.js": "decoy", "decoy/a.svg": "decoy"})
			target := filepath.Join(ext, filepath.FromSlash(tc.swap))
			testHookBeforeOpen = func(shown string) {
				if !strings.HasSuffix(shown, "/"+tc.swap) {
					return
				}
				testHookBeforeOpen = nil
				if err := os.RemoveAll(target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tc.link, target); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { testHookBeforeOpen = nil })
			a := inventoryOf(t, home)
			e := a.Extensions[0]
			if e.Complete {
				t.Errorf("an entry replaced by a symlink mid-walk left the extension complete: %+v", e.Files)
			}
			for _, f := range e.Files {
				if strings.HasPrefix(f.Path, tc.swap) && f.SHA256 == sha("decoy") {
					t.Errorf("%s recorded the symlink target's bytes as a regular file", f.Path)
				}
			}
			if !hasGap(a, "replaced during the walk") {
				t.Errorf("no replacement gap: %+v", a.Gaps)
			}
		})
	}
}

func TestInvalidUTF8NamesAreGapsNotCollisions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX byte filenames")
	}
	build := func(name string, link bool) (*Attestor, bool) {
		home := t.TempDir()
		ext := filepath.Join(home, cursorExt, otherDir)
		writeTree(t, ext, map[string]string{"package.json": `{"publisher":"example","name":"other","version":"1.0.0"}`})
		var err error
		if link {
			err = os.Symlink(name, filepath.Join(ext, "l"))
		} else {
			err = os.WriteFile(filepath.Join(ext, name), []byte("same"), 0o600)
		}
		if err != nil {
			return nil, false // the filesystem refuses non-UTF-8 names (APFS)
		}
		return inventoryOf(t, home), true
	}
	for _, link := range []bool{false, true} {
		a, ok := build("n\xff", link)
		b, ok2 := build("n\xfe", link)
		if !ok || !ok2 {
			t.Logf("link=%v: filesystem refuses non-UTF-8 names; not exercised", link)
			continue
		}
		ea, eb := a.Extensions[0], b.Extensions[0]
		if ea.TreeSHA256 == eb.TreeSHA256 && ea.Complete {
			t.Errorf("link=%v: two different byte names share tree digest %s with complete=true", link, ea.TreeSHA256)
		}
		if ea.Complete || !hasGap(a, "not valid UTF-8") {
			t.Errorf("link=%v: non-UTF-8 name was not a gap: %+v", link, a.Gaps)
		}
	}
}

func TestGapReasonsNeverCarryAnAbsolutePath(t *testing.T) {
	const home = "/Users/alice"
	pe := &fs.PathError{Op: "openat", Path: home + "/.cursor/extensions/x/a.js", Err: syscall.EACCES}
	le := &os.LinkError{Op: "readlink", Old: home + "/.cursor/extensions/x/l", New: "/var/tmp/y", Err: syscall.EINVAL}
	for name, err := range map[string]error{
		"path error":         pe,
		"wrapped path error": fmt.Errorf("reading %s: %w", "/opt/elsewhere/z", pe),
		"nested path error":  &fs.PathError{Op: "open", Path: home, Err: pe},
		"link error":         le,
		"wrapped link error": fmt.Errorf("walk %s: %w", home, le),
		"syscall error":      os.NewSyscallError("openat", syscall.EACCES),
		"joined":             errors.Join(pe, le),
		"opaque with home":   errors.New("stat " + home + "/.cursor: broken"),
	} {
		t.Run(name, func(t *testing.T) {
			a := New()
			a.home = home
			a.gap("~/.cursor/extensions/x", "unreadable: %v", err)
			assertNoAbsolutePathInGaps(t, a, home)
			if r := a.Gaps[0].Reason; strings.Contains(r, "alice") || !strings.HasPrefix(r, "unreadable: ") || r == "unreadable: " {
				t.Errorf("reason %q: want the error kind without the path", r)
			}
		})
	}
}

func TestUnreadableExtensionsDirGapIsHomeRelative(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	home := t.TempDir()
	root := filepath.Join(home, cursorExt)
	writeTree(t, filepath.Join(root, cleanDir), claudeFiles("2.1.312"))
	if err := os.Chmod(root, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o750) })
	a := inventoryOf(t, home)
	if !hasGap(a, "~/.cursor/extensions extensions dir unreadable: ") || !hasGap(a, "permission denied") {
		t.Errorf("unreadable extensions dir not a gap with its cause: %+v", a.Gaps)
	}
}
