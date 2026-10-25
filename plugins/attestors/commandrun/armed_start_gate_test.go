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

package commandrun

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// A process that holds a FAN_OPEN_PERM mark and forks a child whose exec
// opens a marked file deadlocks for good if a GC stop-the-world lands in the
// vfork window (#15542; fork_gc.go). Production avoids it only because the
// build is started through startWithoutCollector, and the fanotify package's
// tests hit it as soon as one of them started a child the plain way (kernel
// matrix run 40208216021). These scans make the guarded start a rule: any
// other start of an exec.Cmd fails here.

// cmdStartMethods are the exec.Cmd methods that fork.
var cmdStartMethods = map[string]bool{"Start": true, "Run": true, "Output": true, "CombinedOutput": true}

// bareCmdStarts returns the positions in fn where an exec.Cmd is forked
// directly: a start method called on exec.Command(...) itself, on a variable
// assigned from exec.Command or exec.CommandContext, or on a *exec.Cmd
// parameter. os.StartProcess and syscall.ForkExec count too.
func bareCmdStarts(fn *ast.FuncDecl) []token.Pos {
	cmds := map[string]bool{}
	if fn.Type.Params != nil {
		for _, f := range fn.Type.Params.List {
			if isExecCmdPtr(f.Type) {
				for _, n := range f.Names {
					cmds[n.Name] = true
				}
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for i, rhs := range as.Rhs {
				if call, ok := rhs.(*ast.CallExpr); ok && isExecCommand(call) && i < len(as.Lhs) {
					if id, ok := as.Lhs[i].(*ast.Ident); ok {
						cmds[id.Name] = true
					}
				}
			}
		}
		return true
	})
	var out []token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok &&
			(pkg.Name == "os" && sel.Sel.Name == "StartProcess" || pkg.Name == "syscall" && sel.Sel.Name == "ForkExec") {
			out = append(out, call.Pos())
			return true
		}
		if !cmdStartMethods[sel.Sel.Name] {
			return true
		}
		switch x := sel.X.(type) {
		case *ast.Ident:
			if cmds[x.Name] {
				out = append(out, call.Pos())
			}
		case *ast.CallExpr:
			if isExecCommand(x) {
				out = append(out, call.Pos())
			}
		}
		return true
	})
	return out
}

func isExecCommand(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "exec" && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext")
}

func isExecCmdPtr(e ast.Expr) bool {
	star, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "exec" && sel.Sel.Name == "Cmd"
}

// scanBareStarts parses files and reports every bare start outside the
// functions allowed, keyed "file:func".
func scanBareStarts(t *testing.T, files []string, allowed map[string]string) (found int) {
	t.Helper()
	fset := token.NewFileSet()
	used := map[string]bool{}
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, pos := range bareCmdStarts(fn) {
				found++
				key := filepath.Base(f) + ":" + fn.Name.Name
				if _, ok := allowed[key]; ok {
					used[key] = true
					continue
				}
				t.Errorf("%s: %s starts a child directly; a process that may hold a FAN_OPEN_PERM mark must fork "+
					"through the guarded start (startWithoutCollector in commandrun, startArmed/runArmed in the "+
					"fanotify tests), or a GC stop-the-world in the vfork window deadlocks it (#15542)",
					fset.Position(pos), fn.Name.Name)
			}
		}
	}
	for key := range allowed {
		if !used[key] {
			t.Errorf("the allow list names %s, which no longer starts a child directly: drop it", key)
		}
	}
	return found
}

// commandrunBareStartAllowed names the production functions that may fork
// directly, with why.
var commandrunBareStartAllowed = map[string]string{
	"fork_gc.go:startWithoutCollector": "the guarded start itself",
	"logstream_collector.go:defaultCollectorHost": "the macOS log-stream sudo probe; only sandbox_trace_darwin.go calls it, " +
		"and fanotify exists only on Linux",
}

func TestEveryProductionForkGoesThroughTheGuardedStart(t *testing.T) {
	all, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range all {
		if strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "_darwin.go") || strings.HasSuffix(f, "_windows.go") {
			continue
		}
		files = append(files, f)
	}
	if scanBareStarts(t, files, commandrunBareStartAllowed) == 0 {
		t.Fatal("found no fork at all: the scan matches nothing and checks nothing")
	}
}

// The fanotify package's tests arm real handlers, several on the filesystem
// their children's programs live on, so each of them forks through startArmed
// or runArmed, with no exception: the helper costs one collection.
func TestEveryFanotifyTestForkGoesThroughStartArmed(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("fanotify", "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]string{"armed_start_linux_test.go:startArmed": "the guarded start itself"}
	if scanBareStarts(t, files, allowed) == 0 {
		t.Fatal("found no fork at all: the scan matches nothing and checks nothing")
	}
}
