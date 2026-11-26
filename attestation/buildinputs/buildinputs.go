// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package buildinputs is a per-target trace policy and the input digest that
// binds a traced build to exactly what it read. cilock computes the digest
// before it traces a target; the platform computes it again from the commit's
// tree and asks for a signed trace that carries it. Both import this one
// implementation, so the two cannot drift
// (docs/design/planned/per-target-trace-policy.md, section 3.1).
package buildinputs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	// StepPrefix names a target's traced-build collection step.
	StepPrefix = "push-build-"
	// SubjectPrefix names the subject that carries a target's input digest.
	SubjectPrefix = "build-inputs:"
	// DigestVersion versions the digest construction. A v1 digest (the
	// prototype's, which bound no repository) never equals a v2 one.
	DigestVersion = "cilock-build-inputs/v2"
	// DigestVersionCommitted is the construction when each regular file also
	// carries the sha256 of its committed bytes (TreeFile.SHA256).
	DigestVersionCommitted = "cilock-build-inputs/v3"

	// MaxTargets, MaxInputs and MaxTreeFiles bound one policy and one tree,
	// so a single evaluation cannot be made unbounded.
	MaxTargets   = 256
	MaxInputs    = 64
	MaxTreeFiles = 200_000
)

var (
	targetNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	// A repository is the platform's row id, a lowercase UUID: never a URL
	// or a git remote, which are observations and not authority.
	repositoryRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// A blob is a git object id (SHA-1 or SHA-256): a file's blob, a
	// symlink's target blob, or the commit a submodule gitlink pins.
	blobRe   = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// treeModes are the git tree entry modes a tracked file can have. The mode
// is hashed with the blob: a regular file and a symlink can share a path and
// a blob id and still read different bytes (cat link > out follows it).
var treeModes = map[string]bool{"100644": true, "100755": true, "120000": true, "160000": true}

// Policy is a repository's build targets.
type Policy struct {
	Targets []Target `json:"targets"`
}

// Target is one thing the repository builds.
type Target struct {
	Name string `json:"name"`
	// Inputs are globs over repository paths: * and ? within a segment, **
	// across any number of segments.
	Inputs []string `json:"inputs"`
	// Command builds the target, run from the repository root.
	Command []string `json:"command"`
	// Product is the repository-relative file or directory the build writes.
	Product string `json:"product"`
	// Depends names the targets whose products this build consumes. Their
	// digests are folded into this one's.
	Depends []string `json:"depends,omitempty"`
}

// TreeFile is one tracked entry of a commit: its path, git mode (100644,
// 100755, 120000 for a symlink, 160000 for a submodule gitlink) and object id
// (the blob, or the commit a gitlink pins).
type TreeFile struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Blob string `json:"blob"`
	// SHA256 is the sha256 of the committed blob's bytes, hex, for a regular
	// file; "" when the client did not supply it. It is the one value a trace's
	// read digests (sha256) can be compared with, since a blob id is a sha1 or
	// sha256 over a header and the bytes. When a target's regular files carry it
	// the input digest folds it in (v3), so the signer of a trace vouches for it
	// and a request's tree cannot substitute another: the trace would no longer
	// be found. The client read the bytes through an object store it verified
	// against the blob id.
	SHA256 string `json:"sha256,omitempty"`
}

// Step is the collection step the target's traced build records under.
func (t Target) Step() string { return StepPrefix + t.Name }

// SubjectName is the subject that carries the target's input digest.
func (t Target) SubjectName() string { return SubjectPrefix + t.Name }

// Covers reports whether repository path p is one of t's inputs.
func (t Target) Covers(p string) bool {
	return slices.ContainsFunc(t.Inputs, func(g string) bool { return MatchGlob(g, p) })
}

// Binds reports whether tree entry f is in t's digest: a covered path, or a
// gitlink or symlink a glob can reach through. Git tracks a submodule as one
// gitlink entry and a directory symlink as one link entry, never the files
// under them, so a glob like vendor/**/*.go selects files the build reads
// there but not the entry that decides what they are. Without the entry,
// moving the pin or the link leaves the digest where it was.
func (t Target) Binds(f TreeFile) bool {
	if t.Covers(f.Path) {
		return true
	}
	if f.Mode != "160000" && f.Mode != "120000" {
		return false
	}
	return slices.ContainsFunc(t.Inputs, func(g string) bool { return MatchesUnder(g, f.Path) })
}

// MatchesUnder reports whether a glob can match some path strictly under
// directory dir. It runs the glob's segments as an automaton over dir's
// segments; a state short of the glob's end once dir is consumed has at least
// one more segment to match, and every segment Validate accepts matches some
// name.
func MatchesUnder(pattern, dir string) bool {
	pat := strings.Split(pattern, "/")
	states := globClosure(pat, map[int]bool{0: true})
	for _, seg := range strings.Split(dir, "/") {
		states = globStep(pat, states, seg)
	}
	for i := range states {
		if i < len(pat) {
			return true
		}
	}
	return false
}

// globStep is the states after one more segment: a ** keeps its state, a
// segment that matches moves past it.
func globStep(pat []string, states map[int]bool, seg string) map[int]bool {
	next := map[int]bool{}
	for i := range states {
		switch {
		case i >= len(pat):
		case pat[i] == "**":
			next[i] = true
		default:
			if ok, err := path.Match(pat[i], seg); err == nil && ok {
				next[i+1] = true
			}
		}
	}
	return globClosure(pat, next)
}

// globClosure adds, for every state at a **, the state past it (** takes
// zero segments).
func globClosure(pat []string, states map[int]bool) map[int]bool {
	for i := range pat {
		if states[i] && pat[i] == "**" {
			states[i+1] = true
		}
	}
	return states
}

// MatchGlob reports whether a repository path matches a glob: * and ? match
// within one segment, ** matches any number of segments. A malformed segment
// matches nothing; Validate refuses one before it gets here. It runs in
// O(len(pattern) * len(name)) segment comparisons whatever the pattern: a
// run of ** segments against a path that does not match is not exponential.
func MatchGlob(pattern, name string) bool {
	pat, segs := strings.Split(pattern, "/"), strings.Split(name, "/")
	// match[j] is whether pat[i:] matches segs[j:], filled from the end.
	match := make([]bool, len(segs)+1)
	match[len(segs)] = true
	for i := len(pat) - 1; i >= 0; i-- {
		next := match
		match = make([]bool, len(segs)+1)
		if pat[i] == "**" {
			// ** takes zero segments (next[j]) or one more (match[j+1]).
			for j := len(segs); j >= 0; j-- {
				match[j] = next[j] || (j < len(segs) && match[j+1])
			}
			continue
		}
		for j := len(segs) - 1; j >= 0; j-- {
			ok, err := path.Match(pat[i], segs[j])
			match[j] = err == nil && ok && next[j+1]
		}
	}
	return match[0]
}

// hasControl reports a byte below 0x20 or DEL: the digest separates fields
// with newlines and NULs, so no field it hashes may carry one.
func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

// ValidGlob reports why a pattern is not a glob MatchGlob can evaluate. A
// pattern it refuses matches nothing under MatchGlob, so a caller that must
// not miss a match treats a refusal as a hit.
func ValidGlob(g string) error { return validGlob(g) }

func validGlob(g string) error {
	if g == "" || hasControl(g) || strings.HasPrefix(g, "/") {
		return errors.New("a glob is a non-empty repository-relative path with no control characters")
	}
	for _, seg := range strings.Split(g, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("a glob has no empty, '.' or '..' segment")
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("segment %q: %w", seg, err)
		}
	}
	return nil
}

func validProduct(p string) bool {
	return p != "" && p != "." && !hasControl(p) && !path.IsAbs(p) &&
		path.Clean(p) == p && p != ".." && !strings.HasPrefix(p, "../")
}

// Validate refuses a policy no evaluation could judge.
func (p Policy) Validate() error {
	if len(p.Targets) == 0 {
		return errors.New("a trace policy needs at least one target")
	}
	if len(p.Targets) > MaxTargets {
		return fmt.Errorf("a trace policy has at most %d targets", MaxTargets)
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if seen[t.Name] {
			return fmt.Errorf("target %q appears twice", t.Name)
		}
		seen[t.Name] = true
		if err := t.validate(); err != nil {
			return err
		}
	}
	_, err := p.Order()
	return err
}

// validate refuses one target no evaluation could judge, on its own.
func (t Target) validate() error {
	if !targetNameRe.MatchString(t.Name) {
		return fmt.Errorf("target name %q: lowercase letters, digits, '.', '_' and '-' only, at most 63", t.Name)
	}
	if len(t.Inputs) == 0 || len(t.Inputs) > MaxInputs {
		return fmt.Errorf("target %q needs between 1 and %d inputs", t.Name, MaxInputs)
	}
	for _, g := range t.Inputs {
		if err := validGlob(g); err != nil {
			return fmt.Errorf("target %q input %q: %w", t.Name, g, err)
		}
	}
	if len(t.Command) == 0 || t.Command[0] == "" {
		return fmt.Errorf("target %q needs a command", t.Name)
	}
	if slices.ContainsFunc(t.Command, hasControl) {
		return fmt.Errorf("target %q: a command argument carries a control character", t.Name)
	}
	if !validProduct(t.Product) {
		return fmt.Errorf("target %q: the product must be a clean repository-relative path", t.Name)
	}
	return nil
}

// Order is the policy's targets with every dependency before its dependents.
// It refuses an unknown dependency and a cycle.
func (p Policy) Order() ([]Target, error) {
	byName := make(map[string]Target, len(p.Targets))
	for _, t := range p.Targets {
		byName[t.Name] = t
	}
	const visiting, done = 1, 2
	state := map[string]int{}
	out := make([]Target, 0, len(p.Targets))
	var visit func(name, from string) error
	visit = func(name, from string) error {
		t, ok := byName[name]
		if !ok {
			return fmt.Errorf("target %q depends on %q, which the policy does not define", from, name)
		}
		switch state[name] {
		case done:
			return nil
		case visiting:
			return fmt.Errorf("target %q is part of a dependency cycle", name)
		}
		state[name] = visiting
		for _, d := range t.Depends {
			if err := visit(d, name); err != nil {
				return err
			}
		}
		state[name] = done
		out = append(out, t)
		return nil
	}
	for _, t := range p.Targets {
		if err := visit(t.Name, t.Name); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ValidateTree refuses a tree whose digest would be ambiguous: too many
// files, a path twice, a path with a NUL or an empty one, or a blob that is
// not a git object id.
func ValidateTree(tree []TreeFile) error {
	if len(tree) > MaxTreeFiles {
		return fmt.Errorf("a tree has at most %d files", MaxTreeFiles)
	}
	seen := make(map[string]bool, len(tree))
	for _, f := range tree {
		if f.Path == "" || strings.ContainsRune(f.Path, 0) {
			return fmt.Errorf("tree path %q: empty or carries a NUL", f.Path)
		}
		if seen[f.Path] {
			return fmt.Errorf("tree path %q appears twice", f.Path)
		}
		seen[f.Path] = true
		if !blobRe.MatchString(f.Blob) {
			return fmt.Errorf("tree path %q: blob %q is not a git object id", f.Path, f.Blob)
		}
		if !treeModes[f.Mode] {
			return fmt.Errorf("tree path %q: mode %q is not a git file, symlink or gitlink mode", f.Path, f.Mode)
		}
		if f.SHA256 != "" && !sha256Re.MatchString(f.SHA256) {
			return fmt.Errorf("tree path %q: sha256 %q is not a lowercase hex sha256", f.Path, f.SHA256)
		}
		if f.SHA256 != "" && f.Mode != "100644" && f.Mode != "100755" {
			return fmt.Errorf("tree path %q: only a regular file carries a sha256", f.Path)
		}
	}
	return nil
}

// Digest is one target's input digest and how many tree files it covers.
type Digest struct {
	Sum   string `json:"sum"`
	Files int    `json:"files"`
}

// Digests is every target's input digest in repository, dependencies folded
// in. repository is the platform's repository row id (a lowercase UUID).
func Digests(repository string, p Policy, tree []TreeFile) (map[string]Digest, error) {
	if !repositoryRe.MatchString(repository) {
		return nil, fmt.Errorf("repository %q is not a platform repository id (a lowercase UUID)", repository)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateTree(tree); err != nil {
		return nil, err
	}
	ordered, err := p.Order()
	if err != nil {
		return nil, err
	}
	sorted := slices.Clone(tree)
	slices.SortFunc(sorted, func(a, b TreeFile) int { return strings.Compare(a.Path, b.Path) })
	out := make(map[string]Digest, len(ordered))
	for _, t := range ordered {
		deps := make(map[string]string, len(t.Depends))
		for _, d := range t.Depends {
			deps[d] = out[d].Sum
		}
		d, err := digest(repository, t, sorted, deps)
		if err != nil {
			return nil, err
		}
		out[t.Name] = d
	}
	return out, nil
}

// digest hashes one target: its repository, name, globs, command, product,
// covered files and dependencies. Every variable-length section is preceded by its
// count and every record ends in a byte its fields cannot carry, so two
// different inputs never write the same bytes.
//
// When the target's regular files carry the sha256 of their committed bytes
// the digest is v3 and folds each in, so a trace signed under it vouches for
// those hashes and a requester cannot change one without losing the trace; with
// none it is the v2 construction, unchanged. Some but not all is refused: the
// digest would not say which comparison the signer committed to.
func digest(repository string, t Target, sortedTree []TreeFile, deps map[string]string) (Digest, error) {
	var files []TreeFile
	regular, hashed := 0, 0
	for _, f := range sortedTree {
		if !t.Binds(f) {
			continue
		}
		files = append(files, f)
		if f.Mode == "100644" || f.Mode == "100755" {
			regular++
			if f.SHA256 != "" {
				hashed++
			}
		}
	}
	if hashed != 0 && hashed != regular {
		return Digest{}, fmt.Errorf("target %s: %d of its %d regular files carry a sha256; give every one or none", t.Name, hashed, regular)
	}
	version := DigestVersion
	if hashed > 0 {
		version = DigestVersionCommitted
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\nrepository %s\ntarget %s\ninputs %d\n", version, repository, t.Name, len(t.Inputs))
	for _, g := range t.Inputs {
		_, _ = fmt.Fprintf(h, "%s\n", g)
	}
	// The command and the product are what the trace was taken OF: a new
	// flag (-tags=fips) or another output path is another build, even when
	// the policy file itself is outside every glob.
	_, _ = fmt.Fprintf(h, "command %d\n", len(t.Command))
	for _, a := range t.Command {
		_, _ = fmt.Fprintf(h, "%s\n", a)
	}
	_, _ = fmt.Fprintf(h, "product %s\n", t.Product)
	_, _ = fmt.Fprintf(h, "files %d\n", len(files))
	for _, f := range files {
		if f.SHA256 != "" {
			_, _ = fmt.Fprintf(h, "%s\x00%s %s %s\n", f.Path, f.Mode, f.Blob, f.SHA256)
			continue
		}
		_, _ = fmt.Fprintf(h, "%s\x00%s %s\n", f.Path, f.Mode, f.Blob)
	}
	_, _ = fmt.Fprintf(h, "depends %d\n", len(deps))
	for _, n := range slices.Sorted(maps.Keys(deps)) {
		_, _ = fmt.Fprintf(h, "%s\x00%s\n", n, deps[n])
	}
	return Digest{Sum: hex.EncodeToString(h.Sum(nil)), Files: len(files)}, nil
}
