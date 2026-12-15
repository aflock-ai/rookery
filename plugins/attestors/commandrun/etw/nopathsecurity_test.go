// jade:ring local

package etw

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// No call in this package that reads or changes a security descriptor takes a pathname. The
// grant is made on a directory held open (grant_windows.go), and a call that names the
// directory by path again would reopen the window the held handle closes: a component swapped
// for a link between the check and the call would redirect what SYSTEM changes. Test files
// are not held to this (they build fixtures); the shipped code is.
func TestNoPathTakingSecurityCalls(t *testing.T) {
	forbidden := map[string]bool{
		"SetNamedSecurityInfo": true, "GetNamedSecurityInfo": true,
		"TreeSetNamedSecurityInfo": true, "TreeResetNamedSecurityInfo": true,
		"TreeSetNamedSecurityInfoW": true, "TreeResetNamedSecurityInfoW": true,
		"SetFileSecurity": true, "GetFileSecurity": true,
		"SetNamedSecurityInfoW": true, "GetNamedSecurityInfoW": true,
		"SetFileSecurityW": true, "GetFileSecurityW": true,
	}
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, n, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		checked++
		ast.Inspect(f, func(x ast.Node) bool {
			id, ok := x.(*ast.Ident)
			if ok && forbidden[id.Name] {
				t.Errorf("%s:%d: %s takes a pathname; use the held handle (GetSecurityInfo/SetSecurityInfo on a heldDir)", n, fset.Position(id.Pos()).Line, id.Name)
			}
			if lit, ok := x.(*ast.BasicLit); ok && lit.Kind == token.STRING && forbidden[strings.Trim(lit.Value, "\"`")] {
				t.Errorf("%s:%d: %s named by string takes a pathname", n, fset.Position(lit.Pos()).Line, lit.Value)
			}
			return true
		})
	}
	if checked < 5 {
		t.Fatalf("only %d non-test files read: the check is not looking at the package", checked)
	}
}
