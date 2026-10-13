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

// jade:ring local

package attestation

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// A build whose working directory sits under a generic OS temp root
// (mktemp -d builds, CI runners that check out into /tmp, macOS
// $TMPDIR under /var/folders) used to get a signed attestation with
// zero products: /tmp/** classified every in-tree write as cache.
// Measured 2026-10-13 on a traced c-make build: 0 products / 77
// materials in /var/tmp vs 302 / 681 under /home. These tests pin
// the rule that the wrapped command's workdir is never cache BY
// VIRTUE OF the temp root alone; everything else is unchanged.

func stubCacheEnv(t *testing.T, env map[string]string) {
	t.Helper()
	orig := getEnvForCachePath
	getEnvForCachePath = func(k string) string { return env[k] }
	t.Cleanup(func() { getEnvForCachePath = orig })
}

func workdirMatcher(t *testing.T, opts CachePatternOptions, workdir string) *CachePathMatcher {
	t.Helper()
	m, errs := NewWorkdirCachePathMatcher(ResolveCachePatternSet(opts), workdir)
	if len(errs) != 0 {
		t.Fatalf("pattern compile errors: %v", errs)
	}
	return m
}

// TestWorkdirMatcher_TempRootWorkdirRecordsProducts is the regression:
// the build's own outputs under a /tmp workdir are products.
func TestWorkdirMatcher_TempRootWorkdirRecordsProducts(t *testing.T) {
	stubCacheEnv(t, nil)
	for _, workdir := range []string{"/tmp/build.Xk3f9", "/var/tmp/ci-run-17"} {
		m := workdirMatcher(t, CachePatternOptions{}, workdir)
		for _, p := range []string{
			workdir + "/out/bin/app",
			workdir + "/libfoo.so",
			workdir + "/deep/nested/dir/artifact.tar",
		} {
			if m.Matches(p) {
				t.Errorf("workdir %s: %q must be a product, was classified as cache", workdir, p)
			}
		}
	}
}

// TestWorkdirMatcher_LanguageCachesInsideWorkdirStillCache: only the
// temp-ROOT patterns are suspended inside the workdir. Tool caches
// that live in-tree are still cache.
func TestWorkdirMatcher_LanguageCachesInsideWorkdirStillCache(t *testing.T) {
	stubCacheEnv(t, nil)
	workdir := "/tmp/build.Xk3f9"
	m := workdirMatcher(t, CachePatternOptions{}, workdir)
	for _, p := range []string{
		workdir + "/src/__pycache__/mod.cpython-312.pyc",
		workdir + "/.cache/go-build/ab/abcd-d",
		workdir + "/go-build1234/b001/_pkg_.a",
		workdir + "/build/CMakeFiles/app.dir/main.c.o",
		workdir + "/target/debug/deps/libx.rlib",
		workdir + "/.deps/main.Plo",
	} {
		if !m.Matches(p) {
			t.Errorf("%q is a language cache inside the workdir and must still be cache", p)
		}
	}
}

// TestWorkdirMatcher_TempOutsideWorkdirStillCache: /tmp outside the
// workdir subtree keeps today's classification, including the
// prefix-sibling case (/tmp/build.X vs /tmp/build.Xyz).
func TestWorkdirMatcher_TempOutsideWorkdirStillCache(t *testing.T) {
	stubCacheEnv(t, nil)
	workdir := "/tmp/build.X"
	m := workdirMatcher(t, CachePatternOptions{}, workdir)
	for _, p := range []string{
		"/tmp/ccAbc123.s",
		"/tmp/go-build99/b001/exe/a.out",
		"/var/tmp/other-run/out",
		"/tmp/build.Xyz/out/app", // same string prefix, different directory
		"/tmp/build.X.bak/out/app",
	} {
		if !m.Matches(p) {
			t.Errorf("%q is outside the workdir and must still be cache", p)
		}
	}
}

// TestWorkdirMatcher_DarwinVarFolders: macOS $TMPDIR lives under
// /var/folders, covered by BOTH the hardcoded /var/folders/** default
// and the env-derived $TMPDIR/** pattern. Both must stand down inside
// the workdir and both must still apply outside it.
func TestWorkdirMatcher_DarwinVarFolders(t *testing.T) {
	const tmpdir = "/var/folders/cl/hvs_k5tj6qb9l3dm1t974phh0000gn/T"
	stubCacheEnv(t, map[string]string{"TMPDIR": tmpdir + "/"})
	workdir := tmpdir + "/TestBuild123/001"
	m := workdirMatcher(t, CachePatternOptions{}, workdir)
	if m.Matches(workdir + "/out/app") {
		t.Errorf("product under a /var/folders workdir classified as cache")
	}
	if !m.Matches(tmpdir + "/go-build4321/b001/exe/main") {
		t.Errorf("$TMPDIR scratch outside the workdir must still be cache")
	}
	if !m.Matches("/var/folders/zz/other/T/x") {
		t.Errorf("/var/folders outside the workdir must still be cache")
	}
}

// TestWorkdirMatcher_SymlinkedWorkdir: on macOS /var is a symlink to
// /private/var. Capture may record the real path while the workdir
// was given in symlink form (or vice versa); the exemption must hold
// for both spellings.
func TestWorkdirMatcher_SymlinkedWorkdir(t *testing.T) {
	stubCacheEnv(t, nil)
	base := t.TempDir()
	target := filepath.Join(base, "real")
	link := filepath.Join(base, "link")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	// Add a pattern that covers the whole temp base so the test does not
	// depend on where t.TempDir lands on this platform.
	opts := CachePatternOptions{Add: []string{base + "/**"}, DisableDefaults: true, DisableSystemQuery: true}
	set := ResolveCachePatternSet(opts)
	// The operator-added pattern is unconditional, so force it into the
	// temp-root class for this test by moving it over explicitly.
	set = ResolvedCachePatterns{TempRoots: set.Patterns}
	m, errs := NewWorkdirCachePathMatcher(set, link)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	real, err := filepath.EvalSymlinks(link)
	if err != nil {
		t.Fatal(err)
	}
	if m.Matches(filepath.Join(real, "out")) {
		t.Errorf("real-path spelling of a symlinked workdir must be exempt")
	}
	if m.Matches(filepath.Join(link, "out")) {
		t.Errorf("symlink spelling of the workdir must be exempt")
	}
	if !m.Matches(filepath.Join(base, "elsewhere")) {
		t.Errorf("sibling of the workdir must still be cache")
	}
}

// TestWorkdirMatcher_OperatorAddWins: an operator who restates /tmp/**
// via --cache-add-pattern means it; the exemption does not apply.
func TestWorkdirMatcher_OperatorAddWins(t *testing.T) {
	stubCacheEnv(t, nil)
	workdir := "/tmp/build.X"
	m := workdirMatcher(t, CachePatternOptions{Add: []string{"/tmp/**"}}, workdir)
	if !m.Matches(workdir + "/out/app") {
		t.Errorf("explicit --cache-add-pattern /tmp/** must classify the workdir as cache")
	}
	// A narrower operator pattern inside the workdir is unconditional too.
	m = workdirMatcher(t, CachePatternOptions{Add: []string{workdir + "/scratch/**"}}, workdir)
	if !m.Matches(workdir + "/scratch/x") {
		t.Errorf("operator pattern under the workdir must still match")
	}
	if m.Matches(workdir + "/out/app") {
		t.Errorf("operator pattern must not widen to the rest of the workdir")
	}
}

// TestWorkdirMatcher_AllowRemovesEntirely: --cache-allow-pattern on a
// temp-root pattern string removes it from both classes.
func TestWorkdirMatcher_AllowRemovesEntirely(t *testing.T) {
	stubCacheEnv(t, nil)
	m := workdirMatcher(t, CachePatternOptions{Allow: []string{"/tmp/**"}}, "/home/me/src")
	if m.Matches("/tmp/anything") {
		t.Errorf("allowed pattern must not match anywhere")
	}
	if !m.Matches("/var/tmp/anything") {
		t.Errorf("other temp roots unaffected by the allow")
	}
}

// TestWorkdirMatcher_NoWorkdirIsLegacyBehavior: NewCachePathMatcher
// and an empty workdir keep today's semantics (everything under /tmp
// is cache). Callers that never pass a workdir see no change.
func TestWorkdirMatcher_NoWorkdirIsLegacyBehavior(t *testing.T) {
	stubCacheEnv(t, nil)
	flat, errs := NewCachePathMatcher(ResolveCachePatterns(CachePatternOptions{}))
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if !flat.Matches("/tmp/build.X/out/app") {
		t.Errorf("flat matcher must keep classifying /tmp as cache")
	}
	m := workdirMatcher(t, CachePatternOptions{}, "")
	if !m.Matches("/tmp/build.X/out/app") {
		t.Errorf("empty workdir must keep classifying /tmp as cache")
	}
}

// TestWorkdirMatcher_RelativePathsNotExempt: the exemption needs an
// absolute path to compare against the workdir. A relative path can't
// match an absolute temp-root glob anyway, so it simply falls through
// to the unconditional patterns.
func TestWorkdirMatcher_RelativePathsNotExempt(t *testing.T) {
	stubCacheEnv(t, nil)
	m := workdirMatcher(t, CachePatternOptions{}, "/tmp/build.X")
	if m.Matches("out/app") {
		t.Errorf("relative product path must not be cache")
	}
	if !m.Matches("src/__pycache__/x.pyc") {
		t.Errorf("relative language-cache path must still be cache")
	}
}

// TestWorkdirMatcher_MatchedPatternNamesTheRule: the warning names the
// pattern that fired, so MatchedPattern must report it.
func TestWorkdirMatcher_MatchedPatternNamesTheRule(t *testing.T) {
	stubCacheEnv(t, nil)
	m := workdirMatcher(t, CachePatternOptions{}, "/home/me/src")
	pat, ok := m.MatchedPattern("/tmp/build/x")
	if !ok || pat != "/tmp/**" {
		t.Errorf("MatchedPattern(/tmp/build/x) = %q,%v; want /tmp/**,true", pat, ok)
	}
	pat, ok = m.MatchedPattern("/home/me/src/.mypy_cache/3.12/x.json")
	if !ok || pat != "**/.mypy_cache/**" {
		t.Errorf("MatchedPattern(mypy_cache) = %q,%v; want **/.mypy_cache/**,true", pat, ok)
	}
	if _, ok = m.MatchedPattern("/home/me/src/out/app"); ok {
		t.Errorf("product path must not report a pattern")
	}
}

// TestResolveCachePatternSet_Classes pins which patterns are temp
// roots and that the flat ResolveCachePatterns is their union, so
// callers still on the flat API see exactly the old list.
func TestResolveCachePatternSet_Classes(t *testing.T) {
	stubCacheEnv(t, map[string]string{"TMPDIR": "/scratch/t", "GOCACHE": "/scratch/gocache"})
	set := ResolveCachePatternSet(CachePatternOptions{})
	roots := map[string]bool{}
	for _, p := range set.TempRoots {
		roots[p] = true
	}
	for _, want := range []string{"/tmp/**", "/var/tmp/**", "/var/folders/**", "**/AppData/Local/Temp/**", "/scratch/t/**"} {
		if !roots[want] {
			t.Errorf("%q should be a temp-root pattern; got %v", want, set.TempRoots)
		}
	}
	for _, p := range set.Patterns {
		if roots[p] {
			t.Errorf("%q appears in both classes", p)
		}
		if p == "/scratch/gocache/**" {
			roots["gocache-seen"] = true
		}
	}
	if !roots["gocache-seen"] {
		t.Errorf("GOCACHE env pattern must be unconditional, got %v", set.Patterns)
	}
	flat := ResolveCachePatterns(CachePatternOptions{})
	union := append(append([]string{}, set.Patterns...), set.TempRoots...)
	sort.Strings(flat)
	sort.Strings(union)
	if len(flat) != len(union) {
		t.Fatalf("flat %d vs union %d", len(flat), len(union))
	}
	for i := range flat {
		if flat[i] != union[i] {
			t.Fatalf("flat list diverged from the set union at %q vs %q", flat[i], union[i])
		}
	}
}

// TestWorkdirMatcher_SymlinkDotDotDoesNotExemptLexicalParent: with
// /tmp/link -> /srv/build/sub, the workdir /tmp/link/.. resolves to
// /srv/build but lexically cleans to /tmp. Only spellings that resolve
// to the real workdir may be exempt; a lexical one that names a
// different directory would exempt all of /tmp (Codex, #12813).
func TestWorkdirMatcher_SymlinkDotDotDoesNotExemptLexicalParent(t *testing.T) {
	stubCacheEnv(t, nil)
	base := t.TempDir()
	tmpRoot := filepath.Join(base, "tmp") // stands in for /tmp
	realParent := filepath.Join(base, "srv", "build")
	if err := os.MkdirAll(filepath.Join(realParent, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tmpRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(realParent, "sub"), filepath.Join(tmpRoot, "link")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	set := ResolvedCachePatterns{TempRoots: []string{tmpRoot + "/**"}}
	m, errs := NewWorkdirCachePathMatcher(set, tmpRoot+"/link/..")
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if !m.Matches(filepath.Join(tmpRoot, "unrelated-scratch.o")) {
		t.Errorf("%s/** outside the resolved workdir must still be cache", tmpRoot)
	}
	for _, s := range m.workdirs {
		if s == tmpRoot {
			t.Errorf("lexical spelling %q does not resolve to the workdir and must not be exempt", s)
		}
	}
}

// TestResolveCachePatternSet_UnconditionalSourceWinsOverlap: GOCACHE
// and TMPDIR naming the same directory produce the same pattern. The
// GOCACHE claim ("this IS cache") must win over the temp-root claim
// ("this sits in a temp root"), or a workdir under that directory
// exempts the configured Go cache (Codex, #12813).
func TestResolveCachePatternSet_UnconditionalSourceWinsOverlap(t *testing.T) {
	stubCacheEnv(t, map[string]string{"TMPDIR": "/scratch", "GOCACHE": "/scratch"})
	set := ResolveCachePatternSet(CachePatternOptions{})
	for _, p := range set.TempRoots {
		if p == "/scratch/**" {
			t.Fatalf("/scratch/** is GOCACHE as well as TMPDIR and must be unconditional, got TempRoots %v", set.TempRoots)
		}
	}
	m := workdirMatcher(t, CachePatternOptions{}, "/scratch/build")
	if !m.Matches("/scratch/build/ab/abcdef-d") {
		t.Errorf("a GOCACHE path inside the workdir must still be cache")
	}
}
