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

// mapCommandMethods are the calls that make a bpf() map command (an
// Iterate's every Next is one, so the whole iteration sits in the closure),
// plus armWriteWatch, whose body is ArmWriteWatch's commands.
var mapCommandMethods = map[string]bool{
	"Lookup": true, "LookupAndDelete": true, "Update": true, "Put": true, "Delete": true,
	"Iterate": true, "NextKey": true, "BatchLookup": true, "BatchUpdate": true, "BatchDelete": true,
	"BatchLookupAndDelete": true, "armWriteWatch": true,
}

// TestEveryMapCommandRunsUnpreempted holds the package to map_commands_linux.go
// (#25548): a map command made outside a closure handed to mapCmd or
// unpreempted can be preempted inside bpf_prog_active on a preemptible
// kernel, and every kprobe twin a task on its CPU reaches meanwhile skips a
// run, which voids the write watch and declares probe misses.
func TestEveryMapCommandRunsUnpreempted(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var bare []string
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "armWriteWatch" {
				continue // its body runs inside mapCmd; each call to it is checked instead
			}
			walkMapCommands(d, false, func(call *ast.CallExpr, covered bool) {
				seen++
				if !covered {
					bare = append(bare, fset.Position(call.Pos()).String())
				}
			})
		}
	}
	if seen < 20 {
		t.Fatalf("found %d map commands; the scan no longer sees them", seen)
	}
	for _, b := range bare {
		t.Errorf("%s: map command outside mapCmd/unpreempted", b)
	}
}

// walkMapCommands calls visit for every map command under n, saying whether
// a closure handed to mapCmd or unpreempted encloses it.
func walkMapCommands(n ast.Node, covered bool, visit func(*ast.CallExpr, bool)) {
	ast.Inspect(n, func(m ast.Node) bool {
		call, ok := m.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && mapCommandMethods[sel.Sel.Name] {
			visit(call, covered)
		}
		if !isUnpreemptedCall(call) {
			return true
		}
		for _, a := range call.Args {
			if lit, ok := a.(*ast.FuncLit); ok {
				walkMapCommands(lit.Body, true, visit)
			} else {
				walkMapCommands(a, covered, visit)
			}
		}
		return false
	})
}

// isUnpreemptedCall: c.mapCmd(f) or unpreempted(p, f).
func isUnpreemptedCall(call *ast.CallExpr) bool {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == "unpreempted"
	case *ast.SelectorExpr:
		return fn.Sel.Name == "mapCmd"
	}
	return false
}

// The scan must see a bare command and pass a wrapped one, or it proves
// nothing.
func TestEveryMapCommandRunsUnpreempted_SeesABareCommand(t *testing.T) {
	src := `package p
func f() {
	_ = m.Lookup(&k, &v)
	c.mapCmd(func() { _ = m.Update(&k, &v, 0) })
	unpreempted(true, func() { it := m.Iterate(); _ = it })
	c.mapCmd(func() { _ = c.armWriteWatch(m, on, 1, 2) })
	_ = c.armWriteWatch(m, on, 1, 2)
}`
	file, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []bool
	walkMapCommands(file, false, func(_ *ast.CallExpr, covered bool) { got = append(got, covered) })
	want := []bool{false, true, true, true, false}
	if len(got) != len(want) {
		t.Fatalf("saw %d commands, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("command %d: covered %v, want %v", i, got[i], want[i])
		}
	}
}
