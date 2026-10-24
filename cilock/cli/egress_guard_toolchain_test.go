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

package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"testing"
)

// goFetchingSubcommands are the go subcommands that may download modules on a
// cold module cache.
var goFetchingSubcommands = map[string]bool{
	"build": true, "install": true, "run": true, "test": true,
	"get": true, "mod": true, "list": true, "vet": true,
}

// TestGoToolchainChildrenLeaveTheEgressGuard holds every test in this package
// that runs a module-fetching go command to the guard's one exception: the
// command's Env is built from egressguard.SetupEnv. The guard is installed for
// the whole test binary (TestMain), and a child that inherits os.Environ()
// inherits its refusing proxy, so on a cold module cache, such as the
// post-merge job's job-private GOMODCACHE, the download of any module the test
// binary did not already need fails with `Get "https://proxy.golang.org/...":
// Forbidden`. A warm shared cache hides that, which is why
// TestTelemetryBinarySmoke passed for weeks and failed the first time it ran
// in that job (#15350).
//
// Every _test.go file is parsed whatever its build tags, so the integration
// tests the local ring never compiles are held too.
func TestGoToolchainChildrenLeaveTheEgressGuard(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, v := range goFetchingCommands(fn.Body) {
				checked++
				if !envFromSetupEnv(fn.Body, v.name) {
					t.Errorf("%s: %s runs `go %s` without %s.Env built from egressguard.SetupEnv(); it inherits the egress guard's proxy and cannot fetch modules on a cold cache (#15350)",
						fset.Position(v.pos), fn.Name.Name, v.sub, v.name)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("found no go toolchain child in this package's tests; the scan is not reading them")
	}
}

type goCommand struct {
	name string
	sub  string
	pos  token.Pos
}

// goFetchingCommands finds `x := exec.Command("go", sub, ...)` and the
// CommandContext form for a module-fetching sub. A go command not bound to a
// name cannot have its Env set, so it is reported under the name "".
func goFetchingCommands(body *ast.BlockStmt) []goCommand {
	var out []goCommand
	bound := map[*ast.CallExpr]string{}
	ast.Inspect(body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == 1 && len(as.Rhs) == 1 {
			if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
				if id, ok := as.Lhs[0].(*ast.Ident); ok {
					bound[call] = id.Name
				}
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "exec" {
			return true
		}
		args := call.Args
		switch sel.Sel.Name {
		case "Command":
		case "CommandContext":
			if len(args) == 0 {
				return true
			}
			args = args[1:]
		default:
			return true
		}
		if len(args) < 2 || stringLit(args[0]) != "go" || !goFetchingSubcommands[stringLit(args[1])] {
			return true
		}
		out = append(out, goCommand{name: bound[call], sub: stringLit(args[1]), pos: call.Pos()})
		return true
	})
	return out
}

// envFromSetupEnv reports whether body assigns name.Env from an expression
// that calls egressguard.SetupEnv.
func envFromSetupEnv(body *ast.BlockStmt, name string) bool {
	if name == "" {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		sel, ok := as.Lhs[0].(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Env" {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != name {
			return true
		}
		ast.Inspect(as.Rhs[0], func(m ast.Node) bool {
			c, ok := m.(*ast.CallExpr)
			if !ok {
				return true
			}
			if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "SetupEnv" {
				if p, ok := s.X.(*ast.Ident); ok && p.Name == "egressguard" {
					found = true
				}
			}
			return true
		})
		return true
	})
	return found
}

func stringLit(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return s
}
