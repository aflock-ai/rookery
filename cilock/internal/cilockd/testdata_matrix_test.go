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

// jade:ring local

package cilockd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// diskReads are the calls that open a path on disk. A testdata path reaching
// one of them works under `jade test`, which runs in the package directory,
// and fails on the cilockd-matrix macOS and Windows legs, which run a
// compiled test binary with no source tree (.github/workflows/cilockd-matrix.yml).
// Such a file must be embedded with //go:embed instead.
var diskReads = map[string]bool{
	"os.ReadFile": true, "os.Open": true, "os.OpenFile": true, "os.ReadDir": true,
	"os.Stat": true, "os.Lstat": true, "os.DirFS": true, "ioutil.ReadFile": true, "ioutil.ReadDir": true,
}

// TestMatrixTestsReadNoTestdataFromDisk walks every test file of the matrix
// packages (internal/cilockd/...) and fails on a disk read of a testdata
// path: a literal argument, or a variable the same function built from one.
func TestMatrixTestsReadNoTestdataFromDisk(t *testing.T) {
	var found []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") || path == "testdata_matrix_test.go" {
			return err
		}
		found = append(found, testdataDiskReads(t, path)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		t.Errorf("%s reads testdata from disk; the cilockd-matrix test binaries run with no source tree, so embed it with //go:embed", f)
	}
}

// The check itself must see the shapes it exists for, or it passes vacuously.
func TestMatrixTestdataCheckSeesEveryShape(t *testing.T) {
	dir := t.TempDir()
	src := `package x
import ("os"; "path/filepath")
func a() { os.ReadFile("testdata/x.json") }
func b(n string) { os.Open("testdata/darwin/" + n) }
func c() { g := filepath.Join("testdata", "x"); os.ReadFile(g) }
func d() { var g string; g = filepath.Join("testdata", "y"); os.Stat(g) }
func ok(fsys interface{ ReadFile(string) ([]byte, error) }) { fsys.ReadFile("testdata/x") }
func write() { g := filepath.Join("testdata", "z"); os.WriteFile(g, nil, 0o600) }
`
	p := filepath.Join(dir, "shapes_test.go")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got := testdataDiskReads(t, p)
	if len(got) != 4 {
		t.Fatalf("found %d disk reads of testdata, want 4 (a, b, c, d; not the embed.FS read or the write):\n%s", len(got), strings.Join(got, "\n"))
	}
}

func testdataDiskReads(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		tainted := map[string]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				for i, rhs := range as.Rhs {
					if i < len(as.Lhs) && mentionsTestdata(rhs, tainted) {
						if id, ok := as.Lhs[i].(*ast.Ident); ok {
							tainted[id.Name] = true
						}
					}
				}
			}
			call, ok := n.(*ast.CallExpr)
			if !ok || !diskReads[callName(call)] || len(call.Args) == 0 {
				return true
			}
			if mentionsTestdata(call.Args[0], tainted) {
				out = append(out, fset.Position(call.Pos()).String())
			}
			return true
		})
	}
	return out
}

func callName(c *ast.CallExpr) string {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return pkg.Name + "." + sel.Sel.Name
}

// mentionsTestdata reports whether e contains a string literal naming a
// testdata path, or an identifier already built from one.
func mentionsTestdata(e ast.Expr, tainted map[string]bool) bool {
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BasicLit:
			if s, err := strconv.Unquote(v.Value); err == nil && (s == "testdata" || strings.HasPrefix(s, "testdata/") || strings.Contains(s, "/testdata/")) {
				hit = true
			}
		case *ast.Ident:
			if tainted[v.Name] {
				hit = true
			}
		}
		return !hit
	})
	return hit
}
