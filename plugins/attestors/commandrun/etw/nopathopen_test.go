// jade:ring local

package etw

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// cilock runs as SYSTEM for a SYSTEM caller's build, and the build's author controls what lies at
// and above many of the paths it opens. A path opened whole is resolved by the system component by
// component as it goes, so a link swapped in above it between a check and the open is followed,
// and a link to a share makes the machine authenticate to the share (review round 35, C1; round
// 34, G2 was the same thing in the grant journal). The one primitive that does not follow is
// walkOpen (walk_windows.go): the volume root, then each component relative to the one above.
//
// This fails if any shipped (non-test) source in this package, or any Windows source in the
// package above it, names a call that takes a pathname, outside walkOpen itself. Test files build
// fixtures and are not held to it. A new call that must take a path is an allowlist entry here
// with a reason, never a quiet addition.
func TestNoPathOpensOutsideTheWalk(t *testing.T) {
	pathCalls := map[string]map[string]bool{
		"windows": set("CreateFile", "CreateFileW", "NtCreateFile", "NtOpenFile", "GetFileAttributes", "GetFileAttributesEx", "FindFirstFile",
			"CreateDirectory", "RemoveDirectory", "DeleteFile", "MoveFileEx", "CopyFile", "GetLongPathName", "GetShortPathName"),
		"syscall": set("CreateFile", "Open", "Stat", "Lstat", "Mkdir", "Unlink", "Rename", "GetFileAttributes", "FindFirstFile"),
		"os": set("Open", "OpenFile", "Create", "CreateTemp", "Stat", "Lstat", "ReadFile", "WriteFile", "ReadDir", "Readlink", "Mkdir", "MkdirAll",
			"MkdirTemp", "Remove", "RemoveAll", "Rename", "Chmod", "Chown", "Truncate", "Symlink", "Link", "DirFS"),
		"ioutil":   set("ReadFile", "WriteFile", "ReadDir", "TempFile", "TempDir"),
		"filepath": set("EvalSymlinks", "Glob", "Walk", "WalkDir"), // Abs is lexical
		"exec":     set("LookPath"),
	}
	// What each function may name, and why: file -> function. ntOpen in walk_windows.go is the
	// primitive itself, and nothing else in that file is exempt. The root package's program digest
	// opens are the others: they open the path whole today, and no Windows trace runs yet (the ETW backend is
	// not wired; docs/design/planned/cilock-windows-etw-tracer.md, "Landing piece B"). The slice
	// that routes a privileged process's digest open through the walk narrows these two entries
	// to the unprivileged open alone.
	allowedFunc := map[string]map[string]string{
		"walk_windows.go": {"ntOpen": "the walk's one open: walkOpen hands it one component relative to a held directory handle (RootDirectory), or the volume root"},
		"../file_identity_windows.go": {
			"openForHashing":         "the program digest open, not yet routed through the walk; no traced Windows run reaches it as SYSTEM until the backend is wired",
			"openForHashingNoFollow": "the program digest open, not yet routed through the walk; no traced Windows run reaches it as SYSTEM until the backend is wired",
		},
	}
	var files []string
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if n := e.Name(); !e.IsDir() && strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			files = append(files, n)
		}
	}
	up, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range up {
		if n := e.Name(); !e.IsDir() && strings.HasSuffix(n, "_windows.go") && !strings.HasSuffix(n, "_test.go") {
			files = append(files, filepath.Join("..", n))
		}
	}
	checked := 0
	for _, n := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, n, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		checked++
		type span struct {
			lo, hi token.Pos
			name   string
		}
		var funcs []span
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				funcs = append(funcs, span{fd.Pos(), fd.End(), fd.Name.Name})
			}
		}
		enclosing := func(p token.Pos) string {
			for _, s := range funcs {
				if p >= s.lo && p < s.hi {
					return s.name
				}
			}
			return ""
		}
		base := filepath.ToSlash(n)
		imported, err := importedNames(f)
		if err != nil {
			t.Errorf("%s: %v", n, err)
		}
		for _, line := range ntOpenRefsOutsideTheWalk(fset, f) {
			t.Errorf("%s:%d: ntOpen named outside walkOpen; open through walkOpen so each component is opened relative to the one above it", n, line)
		}
		ast.Inspect(f, func(x ast.Node) bool {
			sel, ok := x.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || !pathCalls[imported[pkg.Name]][sel.Sel.Name] {
				return true
			}
			if _, ok := allowedFunc[base][enclosing(sel.Pos())]; ok {
				return true
			}
			t.Errorf("%s:%d: %s.%s takes a path; open through walkOpen (walk_windows.go) so no link above it is followed as SYSTEM, or add the function to the allowlist with a reason",
				n, fset.Position(sel.Pos()).Line, pkg.Name, sel.Sel.Name)
			return true
		})
	}
	if checked < 10 {
		t.Fatalf("only %d files read: the check is not looking at the package", checked)
	}
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// importedNames maps each import's local name to the package it names (the last element of its
// path), so an aliased import (w "golang.org/x/sys/windows") is checked as the package it is. A
// dot import would make the calls unqualified, and an import path that does not unquote cannot be
// named, so either is an error.
func importedNames(f *ast.File) (map[string]string, error) {
	imported := map[string]string{}
	for _, spec := range f.Imports {
		ipath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmt.Errorf("import path %s: %w", spec.Path.Value, err)
		}
		pkgName := ipath[strings.LastIndex(ipath, "/")+1:]
		local := pkgName
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == "." {
			return nil, fmt.Errorf("dot import of %s hides its calls from this check", ipath)
		}
		imported[local] = pkgName
	}
	return imported, nil
}

// TestImportedNamesResolvesEverySpellingOfAnImport holds importedNames over every way Go lets a
// file name an import: plain, aliased, and either kind of string literal. A raw-string import
// path that kept its backticks would hide os.Open from the ratchet (review 1 of slice 2, critical).
func TestImportedNamesResolvesEverySpellingOfAnImport(t *testing.T) {
	src := "package p\n\nimport (\n\t\"os\"\n\tw \"golang.org/x/sys/windows\"\n\tfp `path/filepath`\n\t`os/exec`\n)\n"
	f, err := parser.ParseFile(token.NewFileSet(), "p.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	got, err := importedNames(f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"os": "os", "w": "windows", "fp": "filepath", "exec": "exec"}
	for local, pkg := range want {
		if got[local] != pkg {
			t.Errorf("import named %q resolves to %q, want %q (all: %v)", local, got[local], pkg, got)
		}
	}
	dot, err := parser.ParseFile(token.NewFileSet(), "d.go", "package p\n\nimport . \"os\"\n", parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := importedNames(dot); err == nil {
		t.Errorf("a dot import was not refused")
	}
}

// ntOpenRefsOutsideTheWalk lists the lines that name ntOpen outside walkOpen and ntOpen's own
// declaration: a call, and equally a function value taken from it, since ntOpen opens a whole NT
// path as readily as one component.
func ntOpenRefsOutsideTheWalk(fset *token.FileSet, f *ast.File) []int {
	var lines []int
	for _, d := range f.Decls {
		fd, isFunc := d.(*ast.FuncDecl)
		if isFunc && fd.Recv == nil && (fd.Name.Name == "walkOpen" || fd.Name.Name == "ntOpen") {
			continue
		}
		ast.Inspect(d, func(x ast.Node) bool {
			if id, ok := x.(*ast.Ident); ok && id.Name == "ntOpen" {
				lines = append(lines, fset.Position(id.Pos()).Line)
			}
			return true
		})
	}
	return lines
}

// TestNtOpenRefsOutsideTheWalkSeesAFunctionValue holds that the ratchet sees ntOpen taken as a
// value and called through a variable, and a package-level variable bound to it, not only a
// direct call; walkOpen and ntOpen itself may name it (review 2 of slice 2).
func TestNtOpenRefsOutsideTheWalkSeesAFunctionValue(t *testing.T) {
	src := `package p

func ntOpen(root int, name string) int { return ntOpen(root, name) }

func walkOpen() int { return ntOpen(0, "a") }

var opener = ntOpen

func sneaky() int {
	f := ntOpen
	return f(0, "whole path")
}

func direct() int { return ntOpen(0, "whole path") }

type t struct{}

func (t) walkOpen() int { return ntOpen(0, "whole path") }
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := ntOpenRefsOutsideTheWalk(fset, f)
	want := []int{7, 10, 14, 18}
	if len(got) != len(want) {
		t.Fatalf("lines naming ntOpen outside the walk = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("lines naming ntOpen outside the walk = %v, want %v", got, want)
		}
	}
}
