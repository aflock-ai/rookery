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

package attestation

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// productReopenAllowed lists functions under plugins/attestors that digest a
// path and then open the same path again, with the reason each is safe. It
// can only shrink: an entry that no longer matches fails the test. Use
// ReadVerifiedProduct instead of adding to it.
var productReopenAllowed = map[string]string{}

// TestNoProductHashThenReopen fails when an attestor digests a path with
// CalculateDigestSetFromFile and then opens that same path again in the same
// function. The second open reads bytes nobody hashed, so a writer can swap
// the content between the two (#23425); read once with
// attestation.ReadVerifiedProduct, which returns the bytes it digested.
//
// The check is syntactic and per function: the digest argument and the open
// argument must be the same expression. A value carried to another function
// (oci stores the tar path, reopens it, and re-hashes every read against the
// recorded sha256 in finishArchiveDigest) is out of its reach.
func TestNoProductHashThenReopen(t *testing.T) {
	root := filepath.Join(rookeryRootForReopen(t), "plugins", "attestors")
	found := productReopenSites(t, root, false)

	var unlisted []string
	for _, site := range found {
		if _, ok := productReopenAllowed[site]; !ok {
			unlisted = append(unlisted, site)
		}
	}
	if len(unlisted) > 0 {
		t.Errorf("digest-then-reopen of the same path (sign what you hashed: read once with attestation.ReadVerifiedProduct):\n  %s",
			strings.Join(unlisted, "\n  "))
	}
	for site := range productReopenAllowed {
		if !slices.Contains(found, site) {
			t.Errorf("productReopenAllowed entry %q no longer reopens a digested path; delete it", site)
		}
	}
}

// TestProductReopenFinderFlagsTwoOpens pins the finder against a planted
// fixture: the hash-then-reopen shapes are reported, aliased imports included,
// and read-once code, a digest of one path followed by a read of another, and
// a write followed by a digest of the written file are not.
func TestProductReopenFinderFlagsTwoOpens(t *testing.T) {
	got := productReopenSites(t, filepath.Join("testdata", "productreopen"), true)
	want := []string{"twoopen.go:aliasedHashThenReopen", "twoopen.go:hashThenReadFile", "twoopen.go:hashThenReopen"}
	if !slices.Equal(got, want) {
		t.Fatalf("sites = %v, want %v", got, want)
	}
}

// productReopenSites returns "<file relative to root>:<func>" for every
// function in the Go files under root that passes the same expression to
// cryptoutil.CalculateDigestSetFromFile and to os.Open, os.OpenFile or
// os.ReadFile. Test files are skipped; testdata is skipped unless
// includeTestdata is set.
func productReopenSites(t *testing.T, root string, includeTestdata bool) []string {
	t.Helper()
	fset := token.NewFileSet()
	var sites []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" && !includeTestdata {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if reopensDigestedPath(fn.Body, importNames(file)) {
				sites = append(sites, filepath.ToSlash(rel)+":"+fn.Name.Name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	slices.Sort(sites)
	return sites
}

// importNames maps the local name of each import in file to its path, so an
// aliased import of os or cryptoutil is still recognized.
func importNames(file *ast.File) map[string]string {
	names := map[string]string{}
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		name := path[strings.LastIndex(path, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = path
	}
	return names
}

const cryptoutilImport = "github.com/aflock-ai/rookery/attestation/cryptoutil"

// reopensDigestedPath reports whether body opens for reading, after digesting
// it, the same path expression it passed to CalculateDigestSetFromFile. An
// open that comes first (write a report, then hash it) is not a reopen.
func reopensDigestedPath(body *ast.BlockStmt, imports map[string]string) bool {
	digestedAt := map[string]token.Pos{}
	type open struct {
		arg string
		pos token.Pos
	}
	var opens []open
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		arg := types.ExprString(call.Args[0])
		switch {
		case imports[pkg.Name] == cryptoutilImport && sel.Sel.Name == "CalculateDigestSetFromFile":
			if p, seen := digestedAt[arg]; !seen || call.Pos() < p {
				digestedAt[arg] = call.Pos()
			}
		case imports[pkg.Name] == "os" && (sel.Sel.Name == "Open" || sel.Sel.Name == "OpenFile" || sel.Sel.Name == "ReadFile"):
			opens = append(opens, open{arg: arg, pos: call.Pos()})
		}
		return true
	})
	for _, o := range opens {
		if p, ok := digestedAt[o.arg]; ok && o.pos > p {
			return true
		}
	}
	return false
}

// rookeryRootForReopen walks up from the package directory to the rookery
// go.work root.
func rookeryRootForReopen(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.work above the attestation package")
		}
		dir = parent
	}
}
