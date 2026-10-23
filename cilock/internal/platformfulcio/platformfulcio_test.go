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

package platformfulcio

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/stretchr/testify/require"
)

const fulcioImport = "github.com/aflock-ai/rookery/plugins/signers/fulcio"

func TestProviderAlwaysSpeaksHTTP(t *testing.T) {
	require.True(t, Provider().UseHTTP)
	require.True(t, Provider(fulcio.WithUseHTTP(false)).UseHTTP, "an option turned HTTP off")
	p := Provider(fulcio.WithFulcioURL("https://fulcio.example"), fulcio.WithToken("tok"))
	require.Equal(t, "https://fulcio.example", p.FulcioURL)
	require.Equal(t, "tok", p.Token)
}

// Every non-test file in the cilock module that builds a Fulcio provider
// directly (fulcio.New or a FulcioSignerProvider literal) must do it through
// Provider. The node signer built its own with fulcio.New, which defaults to
// gRPC, and every in-launch collection failed against the platform ingress.
func TestNoOtherFulcioConstruction(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	self, err := filepath.Abs(".")
	require.NoError(t, err)

	var offenders []string
	scanned := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == self || d.Name() == "testdata" || d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		scanned++
		alias := ""
		for _, imp := range f.Imports {
			if v, _ := strconv.Unquote(imp.Path.Value); v == fulcioImport {
				alias = path.Base(fulcioImport)
				if imp.Name != nil {
					alias = imp.Name.Name
				}
			}
		}
		if alias == "" || alias == "_" {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var sel *ast.SelectorExpr
			switch x := n.(type) {
			case *ast.CallExpr:
				if s, ok := x.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "New" {
					sel = s
				}
			case *ast.CompositeLit:
				if s, ok := x.Type.(*ast.SelectorExpr); ok && s.Sel.Name == "FulcioSignerProvider" {
					sel = s
				}
			}
			if sel == nil {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == alias {
				rel, _ := filepath.Rel(root, p)
				offenders = append(offenders, rel+":"+strconv.Itoa(fset.Position(sel.Pos()).Line))
			}
			return true
		})
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, scanned, 100, "the walk did not reach the cilock module")
	require.Empty(t, offenders, "build the Fulcio provider with platformfulcio.Provider, which speaks HTTP")
}
