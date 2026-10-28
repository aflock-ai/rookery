// jade:ring local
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

//go:build linux

package ebpf

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A runner that may not raise RLIMIT_MEMLOCK (the merge-queue ring) fails
// every BPF load before the object is judged. A test that loads the object
// without lifting the limit first, or skipping when it cannot, fails the queue
// for a reason that has nothing to do with the change under test (#15845 was
// ejected twice for it). So every test function in this package that loads
// BPF (Open, cebpf.NewCollection, NewCollectionWithOptions) must call
// requireBPF, or handle a "remove memlock" error itself.
func TestEveryBPFLoadingTestLiftsTheMemlockLimit(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var missing []string
	for _, f := range files {
		src, err := os.ReadFile(f) //nolint:gosec // this package's own test files
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			loads, guarded := false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					switch callee := x.Fun.(type) {
					case *ast.Ident:
						switch callee.Name {
						case "Open":
							loads = true
						case "requireBPF":
							guarded = true
						}
					case *ast.SelectorExpr:
						switch callee.Sel.Name {
						case "NewCollection", "NewCollectionWithOptions":
							loads = true
						case "RemoveMemlock":
							guarded = true
						}
					}
				case *ast.BasicLit:
					if strings.Contains(x.Value, "remove memlock") {
						guarded = true
					}
				}
				return true
			})
			if loads && !guarded {
				missing = append(missing, fset.Position(fn.Pos()).String()+" "+fn.Name.Name)
			}
		}
	}
	if len(missing) > 0 {
		t.Fatalf("these tests load BPF without lifting the memlock limit (call requireBPF):\n%s", strings.Join(missing, "\n"))
	}
}
