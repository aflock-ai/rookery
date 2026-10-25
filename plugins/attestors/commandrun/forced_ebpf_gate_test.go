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
	"strconv"
	"testing"
)

// Every test that forces the eBPF backend or opens the eBPF consumer must go
// through skipIfNoEBPFCaps, after forcing it: that is where a kernel that
// cannot load the object (RHEL 8's 4.18, no BPF task storage) skips with the
// missing feature named instead of failing (#15560). The kernel matrix found
// 17, then about 45 more, forced-eBPF tests that failed there; a hand list
// of them would miss the next one, so this reads every test file.
//
// noLoad names the tests that force eBPF and load nothing, with why: they
// assert the refusal or the fallback path, so there is nothing to skip.
var noLoad = map[string]string{
	"TestRefuseHostGlobalTracingCoversEveryEntryPoint": "asserts the shared-host refusal; selectTraceMode must fail before any load",
	"TestSelectTraceMode_ExplicitEbpf_FailsLoudly":     "asserts the no-capability error; skips where eBPF is available",
	"TestPreStartFallsBackToPtraceWhenEBPFCannotStart": "stubs the probe and the consumer start; loads nothing",
}

func TestEveryForcedEBPFTestGoesThroughTheKernelProbe(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked, exempt := 0, map[string]bool{}
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "skipIfNoEBPFCaps" {
				continue
			}
			forced, gate := token.NoPos, token.NoPos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch name := calleeName(call); {
				case name == "skipIfNoEBPFCaps":
					if gate == token.NoPos {
						gate = call.Pos()
					}
				case name == "Setenv" && forcesEBPF(call), name == "openEBPFConsumer", name == "ebpfConsumerStart":
					if forced == token.NoPos {
						forced = call.Pos()
					}
				}
				return true
			})
			if forced == token.NoPos {
				continue
			}
			checked++
			if _, ok := noLoad[fn.Name.Name]; ok {
				exempt[fn.Name.Name] = true
				continue
			}
			switch {
			case gate == token.NoPos:
				t.Errorf("%s: %s forces eBPF but never calls skipIfNoEBPFCaps", fset.Position(forced), fn.Name.Name)
			case gate < forced && calleeIsSetenv(fn.Body, forced):
				t.Errorf("%s: %s calls skipIfNoEBPFCaps before it forces eBPF, so the probe sees the old mode", fset.Position(gate), fn.Name.Name)
			}
		}
	}
	for name := range noLoad {
		if !exempt[name] {
			t.Errorf("noLoad names %s, which no longer forces eBPF: drop it", name)
		}
	}
	if checked == 0 {
		t.Fatal("found no forced-eBPF test: the scan matches nothing and checks nothing")
	}
}

// forcesEBPF reports whether call is Setenv(EnvVarTraceMode, "ebpf").
func forcesEBPF(call *ast.CallExpr) bool {
	if len(call.Args) != 2 {
		return false
	}
	if id, ok := call.Args[0].(*ast.Ident); !ok || id.Name != "EnvVarTraceMode" {
		return false
	}
	lit, ok := call.Args[1].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	v, err := strconv.Unquote(lit.Value)
	return err == nil && v == "ebpf"
}

func calleeName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// calleeIsSetenv reports whether the forcing call at pos is a Setenv (the
// order only matters for the env switch: opening the consumer directly does
// not read it).
func calleeIsSetenv(body *ast.BlockStmt, pos token.Pos) bool {
	is := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && call.Pos() == pos {
			is = calleeName(call) == "Setenv"
		}
		return !is
	})
	return is
}
