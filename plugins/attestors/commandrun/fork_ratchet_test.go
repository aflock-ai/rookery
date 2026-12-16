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
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// forkSites is every place in this attestor that creates a process, and why
// none of them can leave a child holding an open fanotify group when cilock
// dies (#15658). A new site fails TestEveryProcessStartIsClassified until it
// is added here with its reason, and a site started while a group is open
// must go through startWithoutCollector, which sets the parent death signal.
var forkSites = map[string]string{
	"tracing_abort_other.go:newCommand": "builds the build's exec.Cmd and starts nothing: runCmd starts it only " +
		"through startWithoutCollector, which sets Pdeathsig while a group is open (dieWithTheGroup)",
	"etw_resolve.go:etwCommand": "Windows: the build's exec.Cmd with the resolved path and the caller's argv[0]; it " +
		"starts nothing: newCommand hands it to runCmd, which starts it only through startWithoutCollector, and " +
		"Windows has no fanotify group",
	"ebpf/rebuild_linux.go:rebuildBPFAgainstHostKernel": "eBPF setup, in preStartTracingSetup, before " +
		"maybeStartFanotify opens the group",
	"internal/trfuzz/child_linux.go:runChild": "trfuzz test harness, never linked into cilock: it runs as the " +
		"traced build in its own process and opens no fanotify group",
	"internal/trfuzz/harness_linux.go:doExec": "trfuzz test harness, never linked into cilock: it runs as the " +
		"traced build in its own process and opens no fanotify group",
	"logstream_collector.go:defaultCollectorHost": "called only from darwin code, where no group exists",
	"ptrace_setid_broker_linux.go:runSetIDHelper": "the set-id helper the ptrace tracer brokers (#17182): started " +
		"only through startWithoutCollector, which sets Pdeathsig while a group is open (dieWithTheGroup)",
	"sandbox_trace_darwin.go:publishProbe":        "darwin: no fanotify",
	"sandbox_trace_darwin.go:startHeldProbeTo":    "darwin: no fanotify",
	"sandbox_trace_darwin.go:startSandboxSession": "darwin: no fanotify",
	"sandbox_trace_darwin.go:stopCollectorByPipe": "darwin: no fanotify",
}

// processStarts are the calls that create a process.
var processStarts = map[string]bool{
	"exec.Command": true, "exec.CommandContext": true, "os.StartProcess": true,
	"syscall.ForkExec": true, "syscall.StartProcess": true, "unix.ForkExec": true,
}

func parseTree(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(path)] = f
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fset, files
}

func selName(e ast.Expr) string {
	if s, ok := e.(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok {
			return x.Name + "." + s.Sel.Name
		}
	}
	return ""
}

func TestEveryProcessStartIsClassified(t *testing.T) {
	fset, files := parseTree(t)
	found := map[string]bool{}
	for path, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok && processStarts[selName(c.Fun)] {
					key := path + ":" + fn.Name.Name
					found[key] = true
					if _, ok := forkSites[key]; !ok {
						t.Errorf("%s: %s starts a process and is not in forkSites: if it can run while a fanotify "+
							"group is open, start it through startWithoutCollector; either way, add it with its reason (#15658)",
							fset.Position(c.Pos()), fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	var stale []string
	for key := range forkSites {
		if !found[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	for _, key := range stale {
		t.Errorf("forkSites lists %s, which no longer starts a process: remove it", key)
	}
}

// funcBody finds a top-level function or method by name.
func funcBody(t *testing.T, files map[string]*ast.File, name string) *ast.BlockStmt {
	t.Helper()
	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == name && fn.Body != nil {
				return fn.Body
			}
		}
	}
	t.Fatalf("no function %s", name)
	return nil
}

// runCmd starts the build only through startWithoutCollector, and closes the
// group on every way out (a defer that stops the session).
func TestRunCmdStartsOnlyThroughTheGatedStartAndAlwaysClosesTheGroup(t *testing.T) {
	_, files := parseTree(t)
	body := funcBody(t, files, "runCmd")
	gated, deferStop := 0, false
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "startWithoutCollector" {
				gated++
			}
			if s, ok := n.Fun.(*ast.SelectorExpr); ok {
				switch s.Sel.Name {
				case "Start", "Run", "Output", "CombinedOutput":
					if x, ok := s.X.(*ast.Ident); ok && x.Name == "c" {
						t.Errorf("runCmd calls c.%s directly: start the build through startWithoutCollector (#15658)", s.Sel.Name)
					}
				}
			}
		case *ast.DeferStmt:
			ast.Inspect(n.Call, func(m ast.Node) bool {
				if c, ok := m.(*ast.CallExpr); ok {
					if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "stop" {
						if inner, ok := s.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "fanotifySession" {
							deferStop = true
						}
					}
				}
				return true
			})
		}
		return true
	})
	if gated != 1 {
		t.Errorf("runCmd calls startWithoutCollector %d times, want 1", gated)
	}
	if !deferStop {
		t.Errorf("runCmd has no deferred r.fanotifySession.stop(): an error return or a panic would leave the group " +
			"open while later attestors fork (#15658)")
	}
}

// startWithoutCollector sets the parent death signal before it starts a
// gated child.
func TestTheGatedStartSetsTheDeathSignalBeforeItForks(t *testing.T) {
	_, files := parseTree(t)
	body := funcBody(t, files, "startWithoutCollector")
	order := []string{}
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "dieWithTheGroup" {
				order = append(order, "die")
			}
			if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Start" {
				order = append(order, "start")
			}
		}
		return true
	})
	// The ungated start comes first, then the death signal, then the gated start.
	if strings.Join(order, ",") != "start,die,start" {
		t.Errorf("startWithoutCollector calls %v, want an ungated start, then dieWithTheGroup, then the gated start", order)
	}
}
