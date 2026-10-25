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

package nodeshim

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// pathCalls resolve a name on every call, so a file touched through one of
// them is not the inode the shim checked. Everything the shim opens, stats,
// creates or removes before exec goes through safefs or an *at call on a
// descriptor it holds.
var pathCalls = map[string]map[string]bool{
	"os": {"Open": true, "OpenFile": true, "Create": true, "Stat": true, "Lstat": true, "ReadFile": true,
		"WriteFile": true, "Mkdir": true, "MkdirAll": true, "MkdirTemp": true, "Remove": true, "RemoveAll": true,
		"Rename": true, "Readlink": true, "Chmod": true, "Chown": true, "Symlink": true, "Link": true},
	"syscall": {"Exec": true, "Open": true, "Stat": true, "Lstat": true, "Mkdir": true, "Unlink": true},
}

func TestShimTouchesNoFileByPath(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		// A Mac has no fexecve: the darwin shim execs by path, behind
		// launchdbox.TrustedExecutable instead (measure_darwin.go).
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, "_darwin.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		checked++
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); ok && pathCalls[pkg.Name][sel.Sel.Name] {
				t.Errorf("%s: %s.%s resolves a path; use safefs or an *at call on a held descriptor",
					fset.Position(sel.Pos()), pkg.Name, sel.Sel.Name)
			}
			return true
		})
	}
	require.NotZero(t, checked)
}
