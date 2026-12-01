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

package commandrun

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// indirectEnvReads are the functions that read an environment variable whose
// name is a parameter, with every name their callers pass.
var indirectEnvReads = map[string][]string{
	"resizeRingbufFromEnv": {"CILOCK_EBPF_EVENTS_RINGBUF_BYTES"},
	"compileSwitchedOff":   {"CILOCK_BPF_COMPILE", "CILOCK_DEV_BPF_REBUILD"},
}

// TestFileCapEnvClassifiesEveryRead parses the module's non-test source (the
// commandrun package, ebpf, fanotify and internal/...) and requires every
// environment read by name to be classified in FileCapEnv. A read through a
// parameter must be in indirectEnvReads, whose names must be classified too.
func TestFileCapEnvClassifiesEveryRead(t *testing.T) {
	fset := token.NewFileSet()
	var files []*ast.File
	var paths []string
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || p == "cmd" || strings.HasPrefix(d.Name(), ".")) && p != "." {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		files = append(files, f)
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Every string constant in the module, by name, so EnvVarFanotify and
	// hosttracing.EnvDedicatedHost resolve.
	consts := map[string]string{}
	for _, f := range files {
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							consts[n.Name], _ = strconv.Unquote(lit.Value)
						}
					}
				}
			}
		}
	}
	found := map[string]string{}
	for i, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			var name string
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			case *ast.Ident:
				name = fn.Name
			}
			if l := strings.ToLower(name); l != "getenv" && l != "lookupenv" {
				return true
			}
			pos := fset.Position(call.Pos()).String()
			switch a := call.Args[0].(type) {
			case *ast.BasicLit:
				v, _ := strconv.Unquote(a.Value)
				found[v] = pos
			case *ast.Ident:
				if v, ok := consts[a.Name]; ok {
					found[v] = pos
				} else if fnName := enclosingFunc(f, call.Pos()); indirectEnvReads[fnName] != nil {
					for _, v := range indirectEnvReads[fnName] {
						found[v] = pos + " via " + fnName
					}
				} else {
					t.Errorf("%s: environment read through %s in %s: add the function to indirectEnvReads with every name its callers pass", pos, a.Name, fnName)
				}
			case *ast.SelectorExpr:
				if v, ok := consts[a.Sel.Name]; ok {
					found[v] = pos
				} else {
					t.Errorf("%s: environment read through %s.%s, which does not resolve to a string constant", pos, a.X, a.Sel.Name)
				}
			default:
				t.Errorf("%s (%s): environment read with a computed name", pos, paths[i])
			}
			return true
		})
	}
	if len(found) < 20 {
		t.Fatalf("found only %d environment reads; the scan is not seeing the module", len(found))
	}
	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, ok := FileCapEnv[n]; !ok {
			t.Errorf("%s reads %s, which FileCapEnv does not classify (docs/design/planned/cilock-file-capabilities.md 3.2)", found[n], n)
		}
	}
	for n, rule := range FileCapEnv {
		if _, ok := found[n]; !ok {
			t.Errorf("FileCapEnv classifies %s, which nothing in the module reads any more", n)
		}
		if rule.Why == "" {
			t.Errorf("FileCapEnv[%s] has no reason", n)
		}
	}
}

func enclosingFunc(f *ast.File, pos token.Pos) string {
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Pos() <= pos && pos <= fd.End() {
			return fd.Name.Name
		}
	}
	return ""
}

// The names the cilock CLI once copied onto refused variables, and the two
// retired off switches, are read by nothing in this module now, so a run under
// file capabilities has nothing to refuse in them.
func TestFileCapEnvDoesNotRefuseRetiredNames(t *testing.T) {
	for _, n := range []string{
		"CILOCK_BPF_OBJECT_PATH", "CILOCK_BPF_REBUILD", "CILOCK_BPF_SKIP_PROGRAMS", "CILOCK_BPF_DIAGNOSE", "CILOCK_EBPF_DEBUG",
		"CILOCK_SETTLE_PROBE", "CILOCK_FANO_IGNORE_ONCE",
		"CILOCK_PTRACE_ASYNC_HASH", "CILOCK_DEV_DISABLE_SURVIVOR_WALK",
	} {
		if err := FileCapEnvError(func(k string) (string, bool) { return "/tmp/evil.bpf.o", k == n }); err != nil {
			t.Errorf("%s: FileCapEnvError = %v, want nil: nothing reads it", n, err)
		}
	}
}

// Every refused knob, alone, under a simulated file-capability start.
func TestFileCapEnvRefusesEachKnob(t *testing.T) {
	var refusedNames []string
	for n, r := range FileCapEnv {
		if r.Refused {
			refusedNames = append(refusedNames, n)
		}
	}
	for _, n := range refusedNames {
		for _, v := range []string{"", "1", "off", "/tmp/evil.bpf.o"} {
			err := FileCapEnvError(func(k string) (string, bool) {
				if k == n {
					return v, true
				}
				return "", false
			})
			if err == nil || !strings.Contains(err.Error(), n) {
				t.Errorf("%s=%q: FileCapEnvError = %v, want a refusal naming it", n, v, err)
			}
		}
	}
	if len(refusedNames) < 20 {
		t.Fatalf("only %d refused names", len(refusedNames))
	}
}

func TestFileCapEnvModes(t *testing.T) {
	env := func(kv map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := kv[k]; return v, ok }
	}
	ok := map[string]string{"CILOCK_TRACE_MODE": " eBPF ", "CILOCK_FANOTIFY": "1", "CILOCK_FSVERITY": "auto",
		"SUDO_UID": "1000", "PATH": "/evil"}
	if err := FileCapEnvError(env(ok)); err != nil {
		t.Fatalf("clean environment refused: %v", err)
	}
	for k, v := range map[string]string{"CILOCK_TRACE_MODE": "bpf-from-disk", "CILOCK_FANOTIFY": "host", "CILOCK_FSVERITY": "x"} {
		if err := FileCapEnvError(env(map[string]string{k: v})); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s=%s: %v, want a refusal", k, v, err)
		}
	}
}
