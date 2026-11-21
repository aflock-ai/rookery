// Copyright 2026 The Aflock Authors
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

// Package datainventory implements the data-inventory attestor: the ent
// schema stores a repository declares and their fields, each at its exact
// file:line, with ent's own Sensitive() marking. It assigns no classes; it is
// the deterministic recall check for an agentic data-discovery workflow. It
// reads source only; it never connects to a store or samples data.
//
// It signs observations only: what it read at file:line and, per Go package,
// what it saw and did not read. It signs no complete, ok or status verdict; whether
// an inventory is enough is for policy, which knows the repository layout. See
// docs/design/planned/data-inventory-fail-closed.md.
package datainventory

import (
	"crypto"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "data-inventory"
	Type    = "https://aflock.ai/attestations/data-inventory/v0.2"
	RunType = attestation.PreMaterialRunType
)

// ignoredDirs are dependency and VCS trees. Nothing else is skipped: a schema
// under a directory named build or dist is read like any other, so it cannot
// vanish from the inventory without an entry.
var ignoredDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".git": true, ".svn": true, ".hg": true,
	"__pycache__": true, "venv": true, ".venv": true,
}

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() },
		registry.StringConfigOption(
			"search-root",
			"Directory, relative to the working directory, to inventory (default: the working directory)",
			".",
			func(a attestation.Attestor, root string) (attestation.Attestor, error) {
				d, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a data-inventory attestor", a)
				}
				d.Root = root
				return d, nil
			},
		),
		registry.StringConfigOption(
			"scope-base",
			"What the ent/schema directory test is relative to: auto (the nearest ancestor of the working directory holding .git, else the working directory) or working-directory (use when the source is an archive unpacked inside an unrelated checkout)",
			scopeAuto,
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				d, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a data-inventory attestor", a)
				}
				if v != scopeAuto && v != scopeWorkdir {
					return a, fmt.Errorf("scope-base %q is not %q or %q", v, scopeAuto, scopeWorkdir)
				}
				d.scopeBase = v
				return d, nil
			},
		),
	)
	detection.Register(Name, detectorYAML)
}

const (
	scopeAuto    = "auto"
	scopeWorkdir = "working-directory"
)

// New returns an attestor that inventories the working directory.
func New() *Attestor { return &Attestor{Root: "."} }

// Attestor is the data-inventory predicate. The JSON shape is the contract in
// docs/design/planned/data-inventory-fail-closed.md.
type Attestor struct {
	Root       string `json:"root"`
	scopeBase  string // scopeAuto (default) or scopeWorkdir
	searchRoot string // the configured search root, as given
	// ScopeBase says what the directory test for ent/schema was relative to: "git"
	// (the nearest ancestor of the working directory holding .git) or
	// "working-directory" when there is none. It never holds a host path.
	ScopeBase string    `json:"scopeBase"`
	Sources   []Source  `json:"sources"`
	Packages  []Package `json:"packages"`
	Stores    []Store   `json:"stores"`
	Counts    Counts    `json:"counts"`
}

// Source is one file the inventory was built from, digested from the exact
// bytes that were parsed.
type Source struct {
	Path      string               `json:"path"`
	Framework string               `json:"framework"`
	Digest    cryptoutil.DigestSet `json:"digest"`
}

// Location is a position in a source file.
type Location struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

// Package is one Go package directory that imports an ent package or is an
// ent/schema directory. Unread lists, as observations, what the reader saw there
// and did not read (a test file, a build-constrained file, an import outside its
// allowlist, a type it does not follow). An empty list is a fact about the
// reader, not a verdict that the package is covered.
type Package struct {
	Dir    string   `json:"dir"`
	Unread []string `json:"unread"`
}

// Store is one table an ORM schema declares, with the fields the reader read and
// the parts of it the reader saw but could not read.
type Store struct {
	ID         string       `json:"id"`
	Framework  string       `json:"framework"`
	Kind       string       `json:"kind"`
	Name       string       `json:"name"`
	Source     Location     `json:"source"`
	Fields     []Field      `json:"fields"`
	Unresolved []Unresolved `json:"unresolved"`
}

// Field is one column or attribute of a store.
type Field struct {
	Name      string   `json:"name"`
	Column    string   `json:"column"`
	Type      string   `json:"type"`
	Sensitive bool     `json:"sensitive"`
	Source    Location `json:"source"`
}

// Unresolved is a part of a store the parser saw but could not read.
type Unresolved struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Counts are exact totals, computed after the walk.
type Counts struct {
	Stores             int `json:"stores"`
	Fields             int `json:"fields"`
	Packages           int `json:"packages"`
	PackagesWithUnread int `json:"packagesWithUnread"`
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

// Attest walks the search root one directory at a time, reads every non-test Go
// file of a directory that imports an ent package, and fills the predicate. An
// I/O error fails the attestor: a partial inventory is never signed. What the
// reader cannot read is not an error; it makes the package incomplete.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	// Root is the signed path, rewritten below; the configured search root is kept
	// apart so a second Attest of the same instance scans the same directory.
	if a.searchRoot == "" {
		a.searchRoot = a.Root
	}
	if a.searchRoot == "" {
		a.searchRoot = "."
	}
	root := ctx.ResolvePath(a.searchRoot)
	// A root outside the working directory is refused: it would sign ids another
	// checkout can reuse.
	wd := ctx.ResolvePath(".")
	if r, err := filepath.Rel(wd, root); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return fmt.Errorf("data-inventory: search root %s is outside the working directory, so store ids would not name this checkout", a.searchRoot)
	}
	// Every path in the predicate, and so every store id, is relative to the scope
	// base (the git root, else the working directory), so narrowing the search root
	// does not rename a store and two services of one repository never share an id.
	base, scopeBase := wd, scopeWorkdir
	if a.scopeBase != scopeWorkdir {
		base, scopeBase = repoBase(wd)
	}
	a.ScopeBase = scopeBase
	r, err := filepath.Rel(base, root)
	if err != nil {
		return fmt.Errorf("data-inventory: %w", err)
	}
	// The signed root is the validated relative path, never a host path.
	a.Root = filepath.ToSlash(r)
	a.Sources, a.Packages, a.Stores = []Source{}, []Package{}, []Store{}
	if err := rootHasNoSymlink(base, root); err != nil {
		return fmt.Errorf("data-inventory: %w", err)
	}
	if err := a.walk(root, base); err != nil {
		return fmt.Errorf("data-inventory: walk %s: %w", a.Root, err)
	}
	a.finish()
	return nil
}

// repoBase is the directory the ent/schema test is relative to: the nearest
// ancestor of the working directory that holds .git (a directory, or a file for a
// worktree), else the working directory itself. It is repository layout, never
// the name of where the checkout sits, and a run from inside ent/schema reaches
// the same directories as one from the root.
func repoBase(base string) (string, string) {
	for cur := base; ; {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur, "git"
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return base, scopeWorkdir
		}
		cur = parent
	}
}

// isEntSchemaDir reports whether the repository-relative directory is ent/schema
// or ends in it, the directory the detector fires on. The host path is never
// read, so one commit signs the same bytes wherever it is checked out.
func isEntSchemaDir(repoRel string) bool {
	p := filepath.ToSlash(repoRel)
	return p == "ent/schema" || strings.HasSuffix(p, "/ent/schema")
}

// rootHasNoSymlink refuses a search root reached through a symlink below the
// working directory: its target can lie outside the checkout while the signed
// paths read as repository-relative.
func rootHasNoSymlink(base, root string) error {
	rel, err := filepath.Rel(base, root)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	cur := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("search root %s is reached through a symlink (%s), so what it holds may lie outside the checkout", root, cur)
		}
	}
	return nil
}

//nolint:gocognit,gocyclo // one directory: classify each entry, then read the package
func (a *Attestor) walk(dir, base string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var files []*goFile
	var testFiles []string
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		if !e.IsDir() && (strings.HasPrefix(e.Name(), "_") || strings.HasPrefix(e.Name(), ".")) {
			continue // the go tool ignores files that begin with _ or .
		}
		switch {
		case e.IsDir():
			if ignoredDirs[e.Name()] {
				continue
			}
			if err := a.walk(full, base); err != nil {
				return err
			}
		case strings.HasSuffix(e.Name(), "_test.go"):
			// Never parsed. Named when the directory turns out to be in scope, so a
			// directory with only test files does not vanish.
			rel, err := filepath.Rel(base, full)
			if err != nil {
				return err
			}
			testFiles = append(testFiles, filepath.ToSlash(rel))
		case e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".go"):
			rel, err := filepath.Rel(base, full)
			if err != nil {
				return err
			}
			content, err := os.ReadFile(full) //nolint:gosec // G304: path comes from walking the search root
			if err != nil {
				return err
			}
			files = append(files, newGoFile(filepath.ToSlash(rel), content))
		case !e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".go"):
			// Not followed. In a package that imports ent it is a reason the
			// package is incomplete, never a silent gap.
			rel, err := filepath.Rel(base, full)
			if err != nil {
				return err
			}
			// The target is never opened: what it holds can differ between
			// checkouts, so the same tree must sign the same verdict everywhere. The
			// file counts as an ent import and the package is incomplete.
			nr := &goFile{rel: filepath.ToSlash(rel), notRegular: true, importsEnt: true}
			files = append(files, nr)
		}
	}
	relDir, err := filepath.Rel(base, dir)
	if err != nil {
		return err
	}
	pkg, stores := readEntDir(filepath.ToSlash(relDir), isEntSchemaDir(relDir), files, testFiles)
	if pkg == nil {
		return nil
	}
	// Every file of an in-scope directory shapes the inventory, so each is a source.
	for _, g := range files {
		if g.notRegular {
			continue // never read, so there are no bytes to digest; the package reason names it
		}
		ds, err := cryptoutil.CalculateDigestSetFromBytes(g.content, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err != nil {
			return err
		}
		a.Sources = append(a.Sources, Source{Path: g.rel, Framework: entFramework, Digest: ds})
	}
	a.Packages = append(a.Packages, *pkg)
	a.Stores = append(a.Stores, stores...)
	return nil
}

// finish sorts and counts. Every slice is non-nil so the predicate never
// carries null where the schema says array.
func (a *Attestor) finish() {
	a.Counts = Counts{}
	for i := range a.Stores {
		s := &a.Stores[i]
		if s.Fields == nil {
			s.Fields = []Field{}
		}
		if s.Unresolved == nil {
			s.Unresolved = []Unresolved{}
		}
		sort.SliceStable(s.Fields, func(x, y int) bool { return s.Fields[x].Name < s.Fields[y].Name })
		sort.SliceStable(s.Unresolved, func(x, y int) bool {
			if s.Unresolved[x].Line != s.Unresolved[y].Line {
				return s.Unresolved[x].Line < s.Unresolved[y].Line
			}
			return s.Unresolved[x].Reason < s.Unresolved[y].Reason
		})
		a.Counts.Fields += len(s.Fields)
	}
	for i := range a.Packages {
		if a.Packages[i].Unread == nil {
			a.Packages[i].Unread = []string{}
		}
		if len(a.Packages[i].Unread) > 0 {
			a.Counts.PackagesWithUnread++
		}
	}
	a.Counts.Stores, a.Counts.Packages = len(a.Stores), len(a.Packages)
	sort.SliceStable(a.Stores, func(x, y int) bool { return a.Stores[x].ID < a.Stores[y].ID })
	sort.SliceStable(a.Packages, func(x, y int) bool { return a.Packages[x].Dir < a.Packages[y].Dir })
	sort.SliceStable(a.Sources, func(x, y int) bool { return a.Sources[x].Path < a.Sources[y].Path })
}

// Subjects is one data-store:<id> per store, digest sha256(<id>), so other
// evidence joins on the store identity by digest value. A store with unresolved
// parts is still a subject: the predicate lists them.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	out := make(map[string]cryptoutil.DigestSet, len(a.Stores))
	for _, s := range a.Stores {
		ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(s.ID), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err != nil {
			continue
		}
		out["data-store:"+s.ID] = ds
	}
	return out
}
