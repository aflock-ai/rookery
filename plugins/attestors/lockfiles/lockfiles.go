// Copyright 2024 The Witness Contributors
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

package lockfiles

import (
	"crypto"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "lockfiles"
	Type    = "https://aflock.ai/attestations/lockfiles/v0.1"
	RunType = attestation.PreMaterialRunType
)

// ignoredDirs lists directories to skip during recursive search.
var ignoredDirs = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	".git":         true,
	".svn":         true,
	".hg":          true,
	"__pycache__":  true,
	"venv":         true,
	".venv":        true,
	"target":       true,
	"build":        true,
	"dist":         true,
}

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return NewLockfilesAttestor()
	})
	detection.Register(Name, detectorYAML)
}

func NewLockfilesAttestor() attestation.Attestor {
	return &Attestor{
		Lockfiles:   []LockfileInfo{},
		SearchPaths: os.Getenv("WITNESS_LOCKFILES_SEARCH_PATHS"),
	}
}

// Attestor implements the lockfiles attestation type
type Attestor struct {
	Lockfiles   []LockfileInfo `json:"lockfiles"`
	SearchPaths string         `json:"-"`
}

// LockfileInfo stores information about a lockfile
type LockfileInfo struct {
	Filename string               `json:"filename"`
	Content  string               `json:"content"`
	Digest   cryptoutil.DigestSet `json:"digest"`
}

// Name returns the name of the attestation type
func (a *Attestor) Name() string {
	return "lockfiles"
}

// lockfilePatterns returns the list of known lockfile names.
func lockfilePatterns() []string {
	return []string{
		"Gemfile.lock",      // Ruby
		"package-lock.json", // Node.js (npm)
		"yarn.lock",         // Node.js (Yarn)
		"Cargo.lock",        // Rust
		"poetry.lock",       // Python (Poetry)
		"Pipfile.lock",      // Python (Pipenv)
		"uv.lock",           // Python (uv)
		"requirements.txt",  // Python (pip)
		"composer.lock",     // PHP
		"go.sum",            // Go
		"Podfile.lock",      // iOS/macOS (CocoaPods)
		"gradle.lockfile",   // Gradle
		"pnpm-lock.yaml",    // Node.js (pnpm)
		// Haskell: cabal's freeze file, stack's lock, and cabal's solver plan (every
		// unit with the sdist sha256 Hackage's TUF index signs). plan.json is matched
		// at its full relative path only: the bare name is not cabal's.
		"cabal.project.freeze",
		"stack.yaml.lock",
		"dist-newstyle/cache/plan.json",
	}
}

// Attest captures the contents of common lockfiles.
//
// Three modes based on SearchPaths:
//   - Empty (default): search the working directory only
//   - "recursive": recursively search the working tree, ignoring dependency dirs
//   - Colon-separated paths: search only the specified directories
//
// Relative search paths and the recorded filenames are relative to
// ctx.WorkingDir(). cilock never chdirs into --workingdir, so resolving them
// against the process cwd recorded the lockfiles of whatever directory cilock
// was launched from instead of the step's tree.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	patterns := lockfilePatterns()
	a.Lockfiles = []LockfileInfo{}
	root := ctx.WorkingDir()
	if root == "" {
		root = "."
	}

	if a.SearchPaths == "" {
		return a.searchInDirectory(root, ".", patterns)
	}

	if a.SearchPaths == "recursive" {
		return a.searchRecursive(root, patterns)
	}

	for _, dir := range parseSearchPaths(a.SearchPaths) {
		if err := a.searchInDirectory(root, dir, patterns); err != nil {
			return err
		}
	}
	return nil
}

// parseSearchPaths splits a colon-separated (or OS-specific separator) path list.
func parseSearchPaths(paths string) []string {
	var result []string
	for _, p := range filepath.SplitList(paths) {
		trimmed := filepath.Clean(strings.TrimSpace(p))
		if trimmed != "" && trimmed != "." {
			result = append(result, trimmed)
		}
	}
	if len(result) == 0 {
		return []string{"."}
	}
	return result
}

// searchInDirectory searches a single directory for lockfile patterns. A
// relative dir is resolved against root and its matches are recorded relative
// to root; an absolute dir is searched and recorded as given.
func (a *Attestor) searchInDirectory(root, dir string, patterns []string) error {
	for _, pattern := range patterns {
		searchPattern := filepath.Join(dir, pattern)
		if !filepath.IsAbs(dir) {
			// Quote root so a working directory containing glob
			// metacharacters is matched literally; dir keeps its
			// glob semantics.
			searchPattern = filepath.Join(globQuote(root), searchPattern)
		}
		matches, err := filepath.Glob(searchPattern)
		if err != nil {
			return fmt.Errorf("error searching for %s: %w", searchPattern, err)
		}
		for _, match := range matches {
			name := match
			rel, relErr := filepath.Rel(root, match)
			if !filepath.IsAbs(dir) && relErr == nil {
				name = rel
			}
			// A match under the working tree, however its search directory
			// was spelled, is read inside the tree. A directory the operator
			// named outside it bounds the read at the lockfile's own directory.
			boundary := filepath.Dir(match)
			if relErr == nil && filepath.IsLocal(rel) {
				boundary = root
			}
			if err := a.addLockfile(boundary, match, name); err != nil {
				return err
			}
		}
	}
	return nil
}

// globQuote makes s match itself literally under filepath.Match. Each of
// `*`, `?` and `[` becomes a one-rune character class (`[*]`, `[?]`, `[[]`),
// which means the same thing on every OS. Backslash escaping is not an option
// for those: on Windows `\` is the path separator and Match has no escape
// character, so an unquoted `ws[1]` would match a sibling `ws1`. Outside
// Windows a literal `\` in a name is itself a metacharacter and is escaped;
// on Windows it is a separator and passes through.
func globQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '*' || r == '?' || r == '[':
			b.WriteByte('[')
			b.WriteRune(r)
			b.WriteByte(']')
		case r == '\\' && runtime.GOOS != "windows":
			b.WriteString(`\\`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// searchRecursive walks the tree under root looking for lockfiles, skipping
// ignored dirs, and records each match relative to root.
func (a *Attestor) searchRecursive(root string, patterns []string) error {
	m := newPatternMatcher(patterns)

	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			name := info.Name()
			if path != root && (ignoredDirs[name] || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return fmt.Errorf("error relativizing %s: %w", path, err)
		}
		if m.match(info.Name(), rel) {
			return a.addLockfile(root, path, rel)
		}
		return nil
	})
}

// patternMatcher matches a walked file against the lockfile patterns: a bare
// name matches the file's base name, a pattern with a directory part
// (dist-newstyle/cache/plan.json) matches the tail of its relative path.
type patternMatcher struct {
	names map[string]bool
	paths []string
}

func newPatternMatcher(patterns []string) patternMatcher {
	m := patternMatcher{names: make(map[string]bool, len(patterns))}
	for _, p := range patterns {
		if strings.Contains(p, "/") {
			m.paths = append(m.paths, p)
			continue
		}
		m.names[p] = true
	}
	return m
}

func (m patternMatcher) match(base, rel string) bool {
	if m.names[base] {
		return true
	}
	slash := filepath.ToSlash(rel)
	for _, p := range m.paths {
		if slash == p || strings.HasSuffix(slash, "/"+p) {
			return true
		}
	}
	return false
}

// addLockfile reads the lockfile at path, computes its digest, and appends it
// to the attestor under name. The read never leaves boundary.
func (a *Attestor) addLockfile(boundary, path, name string) error {
	content, err := readInside(boundary, path)
	if err != nil {
		return fmt.Errorf("error reading %s: %w", path, err)
	}

	digest, err := cryptoutil.CalculateDigestSetFromBytes(content, []cryptoutil.DigestValue{
		{Hash: crypto.SHA256},
	})
	if err != nil {
		return fmt.Errorf("error computing digest of %s: %w", path, err)
	}

	a.Lockfiles = append(a.Lockfiles, LockfileInfo{
		Filename: name,
		Content:  string(content),
		Digest:   digest,
	})
	return nil
}

// readInside reads path, which lies under boundary, through an os.Root opened
// at boundary. The attestor signs the full content of every lockfile, so a
// lockfile committed as a symlink out of the tree (to a runner credential, to
// /proc/self/environ) would otherwise copy that file into a signed, often
// published, attestation under a lockfile's name. os.Root refuses any
// component that resolves outside boundary at open time, so a swap between
// the glob and the read cannot redirect it either. In-tree symlinks are still
// followed when their target is relative (os.Root refuses an absolute
// target even when it points inside boundary). Only a regular file is read:
// a device or FIFO is no lockfile and may never end, and the open itself does
// not block on a FIFO (openNonBlocking).
func readInside(boundary, path string) ([]byte, error) {
	rel, err := filepath.Rel(boundary, path)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(boundary)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := r.OpenFile(rel, os.O_RDONLY|openNonBlocking, 0)
	if err != nil {
		return nil, fmt.Errorf("open inside %s: %w", boundary, err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%s)", st.Mode().Type())
	}
	return io.ReadAll(f)
}

// RunType implements attestation.Attestor.
func (o *Attestor) RunType() attestation.RunType {
	return RunType
}

// Schema implements attestation.Attestor.
func (o *Attestor) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(&o)
}

// Type implements attestation.Attestor.
func (o *Attestor) Type() string {
	return Type
}

func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	subjects := make(map[string]cryptoutil.DigestSet)
	for _, lockfile := range a.Lockfiles {
		subjectName := fmt.Sprintf("file:%s", lockfile.Filename)
		subjects[subjectName] = lockfile.Digest
	}
	return subjects
}
