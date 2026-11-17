// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"crypto"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/gobwas/glob"
)

// A traced build records absolute paths. When the working directory sits under
// a home directory and a dependency tree is written inside it (a Maven build
// running npm install through frontend-maven-plugin on a Jenkins agent or a
// GitHub runner), the largest contributor three levels deep is the home
// directory itself. The overflow hint used to offer it:
//
//	cause: usually a dependency tree recorded as output; exclude it with
//	--attestor-product-exclude-glob '/home/runner/**'
//
// which, followed, excludes the working directory and the build's own output.
// Measured on a GitHub runner: 0 products and a failed run.

const hintWorkdir = "/home/runner/work/app/app"

// tracedMavenNpmProducts is the shape of that build: node_modules inside the
// working directory, the jar and classes under target/, npm's cache and the
// Maven install outside it.
func tracedMavenNpmProducts(nodeModules int, withDeps bool) map[string]attestation.Product {
	paths := []string{hintWorkdir + "/target/app.jar"}
	for i := range 8 {
		paths = append(paths, fmt.Sprintf("%s/target/classes/C%d.class", hintWorkdir, i))
	}
	if withDeps {
		for i := range nodeModules {
			paths = append(paths, fmt.Sprintf("%s/node_modules/pkg%d/index.js", hintWorkdir, i))
		}
		paths = append(paths, "/home/runner/.npm/_logs/debug.log")
		for i := range 4 {
			paths = append(paths, fmt.Sprintf("/home/runner/.m2/repository/com/example/app/1.0/f%d", i))
		}
	} else {
		for i := range nodeModules {
			paths = append(paths, fmt.Sprintf("%s/out/gen/f%d.txt", hintWorkdir, i))
		}
	}
	out := make(map[string]attestation.Product, len(paths))
	for i, p := range paths {
		out[p] = attestation.Product{Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: fmt.Sprintf("%064x", i+1)}}
	}
	return out
}

func tracedOverflowWarning(t *testing.T, products map[string]attestation.Product) string {
	t.Helper()
	a := New(WithMaxProducts(100), WithCompactInventory(0))
	SetProductsForTesting(a, products)
	a.traceWorkdir, a.traceAbsWorkdir = hintWorkdir, hintWorkdir
	return overLimitMessage(t, a)
}

// suggestedGlob returns the quoted pattern on the suggestion line, or "".
func suggestedGlob(msg string) string {
	line := suggestionLine(msg)
	start := strings.Index(line, "'")
	end := strings.LastIndex(line, "'")
	if start < 0 || end <= start {
		return ""
	}
	return line[start+1 : end]
}

// Whatever the hint suggests must not exclude the build's own output, and must
// still exclude the dependency tree. The pattern is compiled the way the
// product attestor compiles --attestor-product-exclude-glob (glob.Compile, no
// separators), so this checks what following the hint would really do.
func TestOverflowHint_NeverExcludesTheWorkingDirectory(t *testing.T) {
	msg := tracedOverflowWarning(t, tracedMavenNpmProducts(300, true))
	pattern := suggestedGlob(msg)
	if pattern == "" {
		t.Fatalf("the dependency tree is recognisable, so a command is expected:\n%s", msg)
	}
	g, err := glob.Compile(pattern)
	if err != nil {
		t.Fatalf("suggested pattern %q does not compile: %v", pattern, err)
	}
	for _, kept := range []string{hintWorkdir + "/target/app.jar", hintWorkdir + "/target/classes/C0.class"} {
		if g.Match(kept) {
			t.Errorf("following the hint %q would exclude the build's output %s:\n%s", pattern, kept, msg)
		}
	}
	for _, dropped := range []string{hintWorkdir + "/node_modules/pkg0/index.js", "/home/runner/.npm/_logs/debug.log"} {
		if !g.Match(dropped) {
			t.Errorf("the hint %q should exclude the dependency file %s", pattern, dropped)
		}
	}
}

// The message keeps its shape (counts, impact, cause, guide) and says why the
// big directory is not offered, and which dependency folders it saw.
func TestOverflowHint_NamesTheDependencyFoldersItSaw(t *testing.T) {
	msg := tracedOverflowWarning(t, tracedMavenNpmProducts(300, true))
	for _, want := range []string{
		"product attestor: 314 files matched, over the product count limit",
		"also holds the working directory",
		"node_modules (300 files)",
		".m2 (4)",
		".npm (1)",
		"see " + attestation.LargeBuildsProductsAnchor,
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("want %q in:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "'/home/runner/**'") {
		t.Errorf("the home directory holds the working directory and must not be offered:\n%s", msg)
	}
}

// With nothing recognisable as a dependency tree, no command is offered rather
// than one that drops the output; the message points at the include glob.
func TestOverflowHint_OffersNoCommandWhenNothingIsRecognisable(t *testing.T) {
	msg := tracedOverflowWarning(t, tracedMavenNpmProducts(300, false))
	if line := suggestionLine(msg); line != "" {
		t.Fatalf("no dependency tree is recognisable, so no exclude command; got %q in:\n%s", line, msg)
	}
	includeFlag := "--" + "attestor-product-include-glob"
	for _, want := range []string{"also holds the working directory", "no ready-made exclude is offered", includeFlag} {
		if !strings.Contains(msg, want) {
			t.Errorf("want %q in:\n%s", want, msg)
		}
	}
}

// The hint's pattern must actually match traced (absolute) paths. The
// `{**/,}name/**` spelling compiles to a pattern gobwas/glob never matches, so
// a hint in that shape would look right and exclude nothing.
func TestDependencyExcludeGlobMatchesTracedPaths(t *testing.T) {
	for _, cs := range [][]contributor{
		{{dir: "node_modules", count: 1}},
		{{dir: "node_modules", count: 2}, {dir: ".npm", count: 1}},
	} {
		pattern := dependencyExcludeGlob(cs)
		g, err := glob.Compile(pattern)
		if err != nil {
			t.Fatalf("%q does not compile: %v", pattern, err)
		}
		for _, c := range cs {
			p := "/home/runner/work/app/app/" + c.dir + "/pkg/index.js"
			if !g.Match(p) {
				t.Errorf("%q must match %s", pattern, p)
			}
		}
		if g.Match("/home/runner/work/app/app/target/app.jar") {
			t.Errorf("%q must not match the jar", pattern)
		}
	}
	// The spelling the hint must not use, kept here so a later "simplification"
	// back to it fails loudly.
	bad := glob.MustCompile("{**/,}node_modules/**")
	if bad.Match("/home/runner/work/app/app/node_modules/pkg/index.js") || bad.Match("node_modules/pkg/index.js") {
		t.Fatal("gobwas/glob now matches {**/,}node_modules/**; the comment on dependencyExcludeGlob is stale")
	}
}

// A dependency folder name the working directory itself sits under is not
// suggested: excluding it by name would exclude the working directory too.
func TestOverflowHint_SkipsADependencyNameOnTheWorkingDirectoryPath(t *testing.T) {
	got := dependencyContributors([]string{
		"/srv/node_modules/ws/node_modules/x/a.js",
		"/srv/node_modules/ws/out/b.js",
		"/srv/node_modules/ws/.npm/c",
	}, "/srv/node_modules/ws")
	if len(got) != 1 || got[0].dir != ".npm" {
		t.Fatalf("only .npm may be named (node_modules is on the working directory's path); got %+v", got)
	}
}
