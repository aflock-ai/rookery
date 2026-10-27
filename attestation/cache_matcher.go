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

package attestation

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/gobwas/glob"
)

// CachePathMatcher compiles a set of glob patterns and answers
// "is this path a cache/temp artifact?" per file. Built from the
// configured pattern list (defaults ∪ env-derived ∪ user additions,
// minus user allows, optionally with defaults disabled).
//
// Compiled once at attestor-start time and reused across every file
// the framework needs to classify. Pattern compilation is O(N) in
// the pattern count; matching is O(1) per file (linear scan over
// compiled globs, short-circuit on first match).
//
// Three classes of pattern (see ResolvedCachePatterns):
//
//   - patterns match the whole path, anywhere.
//   - segments (the built-in **/<tool layout> defaults such as
//     **/go-build*/**) match only the part of a path BELOW the
//     wrapped command's workdir when the path is inside it, and the
//     whole path otherwise. A directory above the workdir that happens
//     to be named go-build-1 or .cache says nothing about the build's
//     own outputs (#15834).
//   - tempRoots (/tmp/**, /var/tmp/**, /var/folders/**, $TMPDIR/**,
//     ...) match anywhere EXCEPT inside the wrapped command's own
//     workdir. A build that runs from a mktemp -d checkout writes its
//     products there, and "it's under /tmp" is not evidence that a
//     file is cache. With no workdir set the classes are equivalent.
type CachePathMatcher struct {
	patterns  []compiledCachePattern
	segments  []compiledCachePattern
	tempRoots []compiledCachePattern
	// workdirs holds the spellings of the wrapped command's workdir
	// the temp-root exemption compares against: as given, and after
	// EvalSymlinks (macOS /var -> /private/var; a symlinked checkout).
	// Each entry has no trailing slash. Empty = no exemption.
	workdirs []string
}

type compiledCachePattern struct {
	src string
	g   glob.Glob
}

// NewCachePathMatcher compiles the given patterns, all unconditional.
// Invalid globs are skipped with a soft failure (returned via the
// error sentinel slice) so a typo in one CLI flag doesn't block the
// whole attestation. Callers classifying a wrapped command's writes
// should use NewWorkdirCachePathMatcher instead so the workdir
// exemption applies.
func NewCachePathMatcher(patterns []string) (*CachePathMatcher, []error) {
	return NewWorkdirCachePathMatcher(ResolvedCachePatterns{Patterns: patterns}, "")
}

// NewWorkdirCachePathMatcher compiles both pattern classes and pins
// the wrapped command's workdir, under which set.TempRoots do not
// classify. workdir "" disables the exemption.
func NewWorkdirCachePathMatcher(set ResolvedCachePatterns, workdir string) (*CachePathMatcher, []error) {
	m := &CachePathMatcher{
		patterns:  make([]compiledCachePattern, 0, len(set.Patterns)),
		segments:  make([]compiledCachePattern, 0, len(set.Segments)),
		tempRoots: make([]compiledCachePattern, 0, len(set.TempRoots)),
		workdirs:  workdirSpellings(workdir),
	}
	var errs []error
	compile := func(dst *[]compiledCachePattern, srcs []string) {
		for _, p := range srcs {
			g, err := glob.Compile(p, '/')
			if err != nil {
				errs = append(errs, err)
				continue
			}
			*dst = append(*dst, compiledCachePattern{src: p, g: g})
		}
	}
	compile(&m.patterns, set.Patterns)
	compile(&m.segments, set.Segments)
	compile(&m.tempRoots, set.TempRoots)
	return m, errs
}

// workdirSpellings returns the forms of workdir a captured path may
// carry, trailing slashes stripped. Only absolute workdirs take part:
// the exemption is a prefix comparison and a relative workdir has no
// stable prefix to compare against.
//
// Every spelling must name the directory the command actually runs
// in. A lexical spelling can name another one: with /tmp/link ->
// /srv/build/sub, "/tmp/link/.." resolves to /srv/build but cleans to
// /tmp, and exempting "/tmp" would exempt all of it. So a spelling is
// kept only when it resolves to the same real path as workdir; if
// workdir does not resolve at all, only the as-given form is kept.
func workdirSpellings(workdir string) []string {
	if workdir == "" || !filepath.IsAbs(workdir) {
		return nil
	}
	real, err := filepath.EvalSymlinks(workdir)
	if err != nil {
		return []string{strings.TrimRight(workdir, "/")}
	}
	var out []string
	add := func(s string) {
		s = strings.TrimRight(s, "/")
		for _, have := range out {
			if have == s {
				return
			}
		}
		out = append(out, s)
	}
	add(real)
	// As given, and lexically cleaned (a "/cwd/./sub" from a relative
	// --workingdir), each only if it resolves to the same directory.
	for _, s := range []string{workdir, filepath.Clean(workdir)} {
		if r, err := filepath.EvalSymlinks(s); err == nil && r == real {
			add(s)
		}
	}
	return out
}

// Matches returns true if any compiled pattern matches the path.
// Used to classify a file as cache/temp during product attestation.
// Short-circuits on first match.
func (m *CachePathMatcher) Matches(path string) bool {
	_, ok := m.MatchedPattern(path)
	return ok
}

// MatchedPattern reports the pattern that classifies path as cache,
// so diagnostics can name the rule that fired. Unconditional patterns
// are consulted first, then the segment patterns (against the part
// below the workdir for an in-tree path), then the temp roots unless
// the path sits in the workdir. Returns ("", false) for a non-cache
// path.
func (m *CachePathMatcher) MatchedPattern(path string) (string, bool) {
	if m == nil {
		return "", false
	}
	for _, p := range m.patterns {
		if p.g.Match(path) {
			return p.src, true
		}
	}
	rel, inTree := m.belowWorkdir(path)
	if !inTree {
		rel = path
	}
	for _, p := range m.segments {
		if p.g.Match(rel) {
			return p.src, true
		}
	}
	if len(m.tempRoots) == 0 || inTree {
		return "", false
	}
	for _, p := range m.tempRoots {
		if p.g.Match(path) {
			return p.src, true
		}
	}
	return "", false
}

// belowWorkdir returns the part of path below the workdir, with its
// leading "/" ("/out/app" for <workdir>/out/app, "" for the workdir
// itself), and whether path is the workdir or inside it, for any
// recorded spelling. The leading slash keeps **/<name>/** matching a
// cache directory at the top of the tree (<workdir>/.cache/...).
// Relative paths are never inside it: the absolute temp-root globs
// cannot match them either, and the segment patterns see the path
// as given.
func (m *CachePathMatcher) belowWorkdir(path string) (string, bool) {
	if len(m.workdirs) == 0 || !filepath.IsAbs(path) {
		return "", false
	}
	for _, wd := range m.workdirs {
		if path == wd {
			return "", true
		}
		if strings.HasPrefix(path, wd) && len(path) > len(wd) && path[len(wd)] == '/' {
			return path[len(wd):], true
		}
	}
	return "", false
}

// ResolvedCachePatterns is the effective pattern list split into
// the three classes the matcher treats differently.
type ResolvedCachePatterns struct {
	// Patterns classify a matching path as cache wherever it is.
	Patterns []string
	// Segments are the built-in defaults that name a tool's directory
	// layout by segment (**/go-build*/**, **/__pycache__/**, ...).
	// Inside the wrapped command's workdir they match only the part
	// below it, so a checkout under /srv/go-build-1/ is not cache
	// (#15834); outside it they match the whole path as before. An
	// operator --cache-add-pattern of the same string moves it to
	// Patterns.
	Segments []string
	// TempRoots classify a matching path as cache only OUTSIDE the
	// wrapped command's workdir. Membership comes from
	// TempRootCachePatterns plus the TMPDIR/TMP/TEMP env probe; a
	// pattern the operator restated via --cache-add-pattern is moved
	// to Patterns (explicit operator intent is unconditional).
	TempRoots []string
}

// ResolveCachePatterns merges the configured sources into a single
// deduplicated pattern slice. Order:
//
//  1. Built-in defaults (DefaultCachePatterns), unless disabled
//  2. System-discovered env-derived patterns (SystemCachePathsFromEnv),
//     unless disabled
//  3. User-added patterns (additive)
//  4. User-allowed patterns are REMOVED from the final set (operator
//     opt-out for specific defaults/system patterns)
//
// The flat list is the union of all ResolveCachePatternSet classes;
// a matcher built from it with NewCachePathMatcher treats every
// pattern as unconditional (no workdir exemption).
func ResolveCachePatterns(opts CachePatternOptions) []string {
	set := ResolveCachePatternSet(opts)
	out := make([]string, 0, len(set.Patterns)+len(set.Segments)+len(set.TempRoots))
	out = append(out, set.Patterns...)
	out = append(out, set.Segments...)
	out = append(out, set.TempRoots...)
	return out
}

// ResolveCachePatternSet is ResolveCachePatterns with the segment and
// temp-root classes kept apart. All slices are sorted so the first-match
// pattern a diagnostic names is stable between runs.
func ResolveCachePatternSet(opts CachePatternOptions) ResolvedCachePatterns {
	all := make(map[string]struct{}, 256)
	roots := make(map[string]struct{}, 8)
	// uncond records every pattern some source asserts IS cache, as
	// opposed to merely sitting in a temp root. When two sources yield
	// the same pattern (TMPDIR=/scratch and GOCACHE=/scratch), the
	// unconditional claim wins: a workdir under /scratch must not
	// exempt the configured Go cache.
	uncond := make(map[string]struct{}, 256)
	// segs records the built-in **/ defaults; see ResolvedCachePatterns.
	segs := make(map[string]struct{}, 128)
	if !opts.DisableDefaults {
		tempRoots := TempRootCachePatterns()
		for p := range tempRoots {
			roots[p] = struct{}{}
		}
		for p := range DefaultCachePatterns() {
			all[p] = struct{}{}
			if _, isRoot := tempRoots[p]; isRoot {
				continue
			}
			if strings.HasPrefix(p, "**/") {
				segs[p] = struct{}{}
			} else {
				uncond[p] = struct{}{}
			}
		}
	}
	if !opts.DisableSystemQuery {
		for _, p := range systemTempRootPathsFromEnv() {
			all[p] = struct{}{}
			roots[p] = struct{}{}
		}
		for _, p := range systemToolCachePathsFromEnv() {
			all[p] = struct{}{}
			uncond[p] = struct{}{}
		}
	}
	for _, p := range opts.Add {
		all[p] = struct{}{}
		uncond[p] = struct{}{} // operator said so explicitly: no exemption
	}
	for _, p := range opts.Allow {
		delete(all, p)
	}
	return partitionCachePatterns(all, roots, segs, uncond)
}

// partitionCachePatterns sorts every pattern in all into its class. An
// unconditional claim from any source beats both the segment and the
// temp-root class.
func partitionCachePatterns(all, roots, segs, uncond map[string]struct{}) ResolvedCachePatterns {
	var set ResolvedCachePatterns
	for p := range all {
		_, isRoot := roots[p]
		_, isUncond := uncond[p]
		_, isSeg := segs[p]
		switch {
		case isSeg && !isUncond:
			set.Segments = append(set.Segments, p)
		case isRoot && !isUncond:
			set.TempRoots = append(set.TempRoots, p)
		default:
			set.Patterns = append(set.Patterns, p)
		}
	}
	sort.Strings(set.Patterns)
	sort.Strings(set.Segments)
	sort.Strings(set.TempRoots)
	return set
}

// CachePatternOptions controls how the framework constructs the
// effective cache pattern list. Wired from CLI flags + env vars on
// the cilock side; defaulted to "use built-ins + env query" for
// callers that don't customize.
type CachePatternOptions struct {
	// Add appends user-supplied patterns to the effective set.
	// Glob syntax (gobwas/glob): * matches any non-/ sequence;
	// ** matches any sequence including /. Repeatable via
	// --cache-add-pattern.
	Add []string

	// Allow removes patterns from the effective set. Useful when
	// a default classifies something the operator wants to treat
	// as a product instead. Matches exact pattern strings, not
	// paths, e.g. --cache-allow-pattern="**/target/release/**"
	// to keep release binaries as products on a Rust project.
	Allow []string

	// DisableDefaults drops the entire DefaultCachePatterns set
	// from the effective list. Operators who want full control
	// of classification (e.g., a sealed-environment compliance
	// build) use this + an explicit Add list.
	DisableDefaults bool

	// DisableSystemQuery drops env-var-derived patterns. Useful
	// in containerized builds where the host env should NOT
	// influence cache classification.
	DisableSystemQuery bool
}
