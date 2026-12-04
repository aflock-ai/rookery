// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/credguard"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// TestTheRegistryDefaultTransportIsGuarded: a go-containerregistry call that
// names no transport uses remote.DefaultTransport, not http.DefaultTransport,
// so the guard has to be on it too (#25004).
func TestTheRegistryDefaultTransportIsGuarded(t *testing.T) {
	basic, err := http.NewRequest(http.MethodGet, "http://10.255.255.1:5000/v2/", nil)
	if err != nil {
		t.Fatal(err)
	}
	basic.SetBasicAuth("u", "p")
	// ggcr's oauth exchange: the identity token rides in the form body.
	oauth, err := http.NewRequest(http.MethodPost, "http://10.255.255.1:5000/token", strings.NewReader("grant_type=refresh_token&refresh_token=tok"))
	if err != nil {
		t.Fatal(err)
	}
	oauth.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for name, req := range map[string]*http.Request{"basic": basic, "oauth form": oauth} {
		resp, err := remote.DefaultTransport.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, credguard.ErrCleartextCredential) {
			t.Errorf("remote.DefaultTransport, %s: err = %v, want ErrCleartextCredential", name, err)
		}
	}
}

var baseAssign = regexp.MustCompile(`(\w+) := &\w+\{base: reg\.transport\(\)`)

// TestEveryRegistryTransportIsGuarded is TestEveryTransportIsGuarded for
// go-containerregistry, which brings its own transport (#25004). In cilock's
// source:
//   - a WithTransport option takes ociattach's guarded transport, directly or
//     as the base of a wrapper built on the same line as `base: reg.transport()`;
//   - remote.DefaultTransport is named only where credguard wraps it, and in
//     cleartext_guard.go, which guards it;
//   - a registry credential option sits only in an ociattach.Registry literal,
//     whose options ociattach completes with its guarded transport.
//
// A ggcr call that names no transport gets remote.DefaultTransport, which
// cleartext_guard.go guards; TestTheRegistryDefaultTransportIsGuarded holds it.
func TestEveryRegistryTransportIsGuarded(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(filepath.Join(root, "cilock"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(path) //nolint:gosec // a repository source file
		if err != nil {
			return err
		}
		guardedVars := map[string]bool{}
		for _, m := range baseAssign.FindAllStringSubmatch(string(b), -1) {
			guardedVars[m[1]] = true
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, b, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "WithTransport" {
				return true
			}
			arg := "?"
			if len(call.Args) == 1 {
				arg = types.ExprString(call.Args[0])
			}
			if arg != "r.transport()" && !guardedVars[arg] {
				t.Errorf("%s:%d passes WithTransport(%s), which is not ociattach's guarded transport; a registry credential on it could go out in clear (#25004)", rel, fset.Position(call.Pos()).Line, arg)
			}
			return true
		})
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "//") {
				continue
			}
			// cleartext_guard.go is where remote.DefaultTransport is guarded.
			if strings.Contains(code, "remote.DefaultTransport") && !strings.Contains(code, "credguard.") && rel != "cilock/cli/cleartext_guard.go" {
				t.Errorf("%s:%d uses remote.DefaultTransport without credguard on the same line (#25004)", rel, i+1)
			}
			if strings.Contains(code, "remote.WithAuth") && !inRegistryLiteral(lines, i) {
				t.Errorf("%s:%d sets a registry credential outside an ociattach.Registry literal; build the options with ociattach.Registry so they take its guarded transport (#25004)", rel, i+1)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// inRegistryLiteral reports whether line i is inside an ociattach.Registry
// composite literal that opens at most a few lines above it.
func inRegistryLiteral(lines []string, i int) bool {
	for j := i; j >= 0 && j >= i-5; j-- {
		if strings.Contains(lines[j], "ociattach.Registry{") {
			return true
		}
		if j < i && strings.TrimSpace(lines[j]) == "}" {
			return false
		}
	}
	return false
}
