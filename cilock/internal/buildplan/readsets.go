// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package buildplan

// Read sets the toolchain decides from a file's contents rather than from
// the tree's shape: a cargo build script's reads and a tsconfig's includes.
// Each came from a traced run in the simulation corpus whose verdict was
// inputs-too-narrow (readsets_test.go names the run). When a read cannot be
// derived the rule widens: an extra input costs a rerun, a missing one is a
// refusal.

import (
	"encoding/json"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// --- cargo build scripts ------------------------------------------------

var (
	rerunIfChanged = regexp.MustCompile(`cargo::?rerun-if-changed=([^"\\\s]+)`)
	quotedString   = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
)

// buildScriptInputs is what the build scripts of the crates under dir read.
// cargo runs build.rs in its package directory and reruns it only when a
// rerun-if-changed path changes; one that names none is rerun on any change
// in the package, and may read any of it, so the package is the input.
// Every path a script names (rerun-if-changed, or a string literal that is a
// tracked file or directory) is an input, declared or not.
func (x *detector) buildScriptInputs(dir string) []string {
	var out []string
	for _, f := range x.tree {
		if path.Base(f.Path) != "build.rs" || !strings.HasPrefix(f.Path, under(dir, "")) || dependencyDir(path.Dir(f.Path)) {
			continue
		}
		pkg := path.Dir(f.Path)
		b, err := os.ReadFile(path.Join(x.root, f.Path)) //nolint:gosec // a tracked path of the repository being drafted
		if err != nil {
			out = append(out, under(pkg, "**")) // unread is undeclared
			continue
		}
		src := string(b)
		declared := rerunIfChanged.FindAllStringSubmatch(src, -1)
		widen := len(declared) == 0
		for _, m := range declared {
			p := x.trackedPath(pkg, m[1])
			// A declared path init cannot resolve (a computed {p}, a file
			// the build writes) is read as undeclared.
			widen = widen || len(p) == 0
			out = append(out, p...)
		}
		if widen {
			// Undeclared: the package, and still every tracked path the
			// script names, which may lie outside it (../VERSION; Codex, #18140).
			out = append(out, under(pkg, "**"))
		}
		for _, m := range quotedString.FindAllStringSubmatch(src, -1) {
			out = append(out, x.trackedPath(pkg, m[1])...)
		}
	}
	return out
}

// trackedPath resolves rel against dir and returns it as an input when it
// names a tracked file (the file) or a directory holding tracked files
// (everything under it). Anything else, or a path leaving the repository,
// is no input.
func (x *detector) trackedPath(dir, rel string) []string {
	if rel == "" || path.IsAbs(rel) || strings.ContainsAny(rel, "{}$\n") {
		return nil
	}
	p := path.Clean(path.Join(dir, rel))
	if p == ".." || strings.HasPrefix(p, "../") {
		return nil
	}
	if x.has[p] {
		return []string{p}
	}
	if p == "." {
		return []string{"**"}
	}
	for _, f := range x.tree {
		if strings.HasPrefix(f.Path, p+"/") {
			return []string{p + "/**"}
		}
	}
	return nil
}

// --- TypeScript ---------------------------------------------------------

// tsconfigInputs is what tsc reads through dir's tsconfig.json beyond dir:
// the config and its extends chain, the files and include globs in effect
// (the nearest config in the chain that sets each, relative to that config:
// a child's include replaces its base's), and the projects the config itself
// references, each followed the same way (tsc -b). A base's references are
// not inherited, so they are never followed. A config that does not parse is
// read as naming nothing; its own directory is an input of the target anyway.
func (x *detector) tsconfigInputs(dir string) []string {
	w := tsconfigWalk{x: x, seen: map[string]bool{}}
	w.project(under(dir, "tsconfig.json"))
	return w.out
}

// tsconfig is the part of a tsconfig.json that names what tsc reads.
type tsconfig struct {
	Extends    json.RawMessage `json:"extends"`
	Files      *[]string       `json:"files"`
	Include    *[]string       `json:"include"`
	References []struct {
		Path string `json:"path"`
	} `json:"references"`
}

// tsconfigWalk follows projects transitively, each once.
type tsconfigWalk struct {
	x    *detector
	seen map[string]bool
	out  []string
}

// read parses cfg, or reports false when it is untracked or unparsable.
func (w *tsconfigWalk) read(cfg string) (tsconfig, bool) {
	var c tsconfig
	if !w.x.has[cfg] {
		return c, false
	}
	b, err := os.ReadFile(path.Join(w.x.root, cfg)) //nolint:gosec // a tracked path of the repository being drafted
	if err != nil || json.Unmarshal(jsonc(b), &c) != nil {
		return c, false
	}
	return c, true
}

// chain is cfg and every config it extends in precedence order, each once:
// the child, then its extends entries last first (tsc lets a later base
// override an earlier one, Codex #18140), each followed by its own bases.
func (w *tsconfigWalk) chain(cfg string) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(string)
	walk = func(c string) {
		if seen[c] || !w.x.has[c] {
			return
		}
		seen[c] = true
		out = append(out, c)
		t, ok := w.read(c)
		if !ok {
			return
		}
		extends := tsconfigExtends(t.Extends)
		slices.Reverse(extends)
		for _, e := range extends {
			if !strings.HasPrefix(e, ".") {
				continue // a package's config, under node_modules: the install covers it
			}
			p := path.Clean(path.Join(path.Dir(c), e))
			if !w.x.has[p] && w.x.has[p+".json"] {
				p += ".json"
			}
			walk(p)
		}
	}
	walk(cfg)
	return out
}

func (w *tsconfigWalk) project(cfg string) {
	if w.seen[cfg] || !w.x.has[cfg] {
		return
	}
	w.seen[cfg] = true
	chain := w.chain(cfg)
	w.out = append(w.out, chain...)
	filesSet, includeSet := false, false
	for _, c := range chain {
		t, ok := w.read(c)
		if !ok {
			continue
		}
		cdir := path.Dir(c)
		if t.Files != nil && !filesSet {
			filesSet = true
			for _, f := range *t.Files {
				w.out = append(w.out, w.x.trackedPath(cdir, f)...)
			}
		}
		if t.Include != nil && !includeSet {
			includeSet = true
			for _, inc := range *t.Include {
				w.include(cdir, inc)
			}
		}
	}
	if t, ok := w.read(cfg); ok {
		for _, r := range t.References {
			w.reference(path.Dir(cfg), r.Path)
		}
	}
}

// tsconfigExtends is extends as a list: tsc takes one string or an array.
func tsconfigExtends(raw json.RawMessage) []string {
	var extends []string
	if json.Unmarshal(raw, &extends) == nil {
		return extends
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	return nil
}

func (w *tsconfigWalk) include(cdir, inc string) {
	if !strings.ContainsAny(inc, "*?") {
		w.out = append(w.out, w.x.trackedPath(cdir, inc)...)
		return
	}
	if p := path.Clean(path.Join(cdir, inc)); p != ".." && !strings.HasPrefix(p, "../") {
		w.out = append(w.out, p)
	}
}

func (w *tsconfigWalk) reference(cdir, ref string) {
	p := path.Clean(path.Join(cdir, ref))
	if !strings.HasSuffix(p, ".json") {
		p = under(p, "tsconfig.json")
	}
	// tsc -b builds the referenced project, whatever its config is named
	// (../lib/tsconfig.build.json; Codex, #18140): with no files or include
	// it compiles everything under the config's directory, so that directory
	// is an input. Wider than an explicit include, and never narrower.
	if w.x.has[p] {
		w.out = append(w.out, under(path.Dir(p), "**"))
	}
	w.project(p)
}

// jsonc strips the comments and trailing commas tsconfig allows, leaving
// strings untouched.
func jsonc(b []byte) []byte {
	return trailingCommas(stripComments(b))
}

// scanJSON copies b, handing each byte outside a string to f, which returns
// how many bytes to skip and whether to keep the current one.
func scanJSON(b []byte, f func(i int) (skip int, keep bool)) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			j := i + 1
			for j < len(b) && b[j] != '"' {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j, len(b)-1)
			out = append(out, b[i:j+1]...)
			i = j
			continue
		}
		skip, keep := f(i)
		if keep {
			out = append(out, b[i])
		}
		i += skip
	}
	return out
}

func stripComments(b []byte) []byte {
	return scanJSON(b, func(i int) (int, bool) {
		if b[i] != '/' || i+1 >= len(b) {
			return 0, true
		}
		switch b[i+1] {
		case '/':
			n := strings.IndexByte(string(b[i:]), '\n')
			if n < 0 {
				return len(b), false
			}
			return n - 1, false
		case '*':
			n := strings.Index(string(b[i+2:]), "*/")
			if n < 0 {
				return len(b), false
			}
			return n + 3, false
		}
		return 0, true
	})
}

func trailingCommas(b []byte) []byte {
	return scanJSON(b, func(i int) (int, bool) {
		if b[i] != ',' {
			return 0, true
		}
		rest := strings.TrimLeft(string(b[i+1:]), " \t\r\n")
		return 0, rest == "" || (rest[0] != ']' && rest[0] != '}')
	})
}

// --- go generate --------------------------------------------------------

var goGenerateLine = regexp.MustCompile(`(?m)^//go:generate[ \t].*$`)

// goGenerateInputs reports whether the module under dir has go:generate
// directives, and what they read. The drafted command runs them all
// (go generate ./...), as it did before read sets: which outputs are
// committed is not guessed, because every guess init made could skip a
// generator whose output a clean checkout lacks (a bpf2go wrapper committed
// without its .o), and a selection frozen into the command goes stale when a
// directive is edited (Codex, #18140). go generate runs a directive in its
// package directory: each argument that is a tracked path is an input, and
// so is every tracked path a string literal of the generator's own Go source
// names (go run ./tools/gen opening ../../data/colors.txt). A directive that
// names nothing tracked makes its package directory the input; the generator
// may read anything, and that is the narrowest guess that is not a refusal
// by construction.
func (x *detector) goGenerateInputs(dir string) (bool, []string) {
	directives := x.goGenerateDirectives(dir)
	var out []string
	for pkg, lines := range directives {
		for _, line := range lines {
			named := x.goGenerateReads(pkg, strings.TrimPrefix(line, "//go:generate"))
			if len(named) == 0 {
				// Per directive: a sibling's tracked argument says nothing
				// about what this generator reads (Codex, #18140).
				named = []string{under(pkg, "**")}
			}
			out = append(out, named...)
		}
	}
	slices.Sort(out)
	return len(directives) > 0, slices.Compact(out)
}

// goGenerateDirectives is every go:generate line of the module at dir, by
// package directory. A nested module's packages are its own: go generate
// ./... in dir does not reach them.
func (x *detector) goGenerateDirectives(dir string) map[string][]string {
	directives := map[string][]string{}
	for _, f := range x.tree {
		if !strings.HasPrefix(f.Path, under(dir, "")) || !strings.HasSuffix(f.Path, ".go") || dependencyDir(path.Dir(f.Path)) {
			continue
		}
		pkg := path.Dir(f.Path)
		if x.inNestedModule(dir, pkg) {
			continue
		}
		b, err := os.ReadFile(path.Join(x.root, f.Path)) //nolint:gosec // a tracked path of the repository being drafted
		if err != nil {
			continue
		}
		for _, m := range goGenerateLine.FindAllString(string(b), -1) {
			directives[pkg] = append(directives[pkg], strings.TrimSpace(m))
		}
	}
	return directives
}

// inNestedModule reports whether pkg, under the module at dir, belongs to a
// module of its own: a go.mod in pkg or a directory between it and dir.
func (x *detector) inNestedModule(dir, pkg string) bool {
	for d := pkg; d != dir && d != "." && d != "/"; d = path.Dir(d) {
		if x.has[under(d, "go.mod")] {
			return true
		}
	}
	return false
}

// goGenerateReads is every tracked path one directive in pkg names, and the
// tracked paths a named generator package's string literals name.
func (x *detector) goGenerateReads(pkg, line string) []string {
	var named []string
	prev := ""
	for _, arg := range strings.Fields(line) {
		arg = strings.Trim(arg, `"'`)
		if _, v, ok := strings.Cut(arg, "="); ok && strings.HasPrefix(arg, "-") {
			arg = v
		}
		if arg == "." {
			if prev == "run" {
				// go run . runs the directive's own package: its literals
				// name the generator's reads.
				named = append(named, x.goSourceLiterals(pkg, pkg)...)
			}
			prev = arg
			continue // otherwise an output directory, not a read
		}
		prev = arg
		for _, p := range x.trackedPath(pkg, arg) {
			named = append(named, p)
			if gen, ok := strings.CutSuffix(p, "/**"); ok {
				named = append(named, x.goSourceLiterals(gen, pkg)...)
			} else if strings.HasSuffix(p, ".go") {
				// go run gen.go: the generator's package is the file's directory.
				named = append(named, x.goSourceLiterals(path.Dir(p), pkg)...)
			}
		}
	}
	return named
}

// goSourceLiterals is every tracked path a string literal in the Go files of
// gen names, resolved from cwd (where go generate runs the generator).
func (x *detector) goSourceLiterals(gen, cwd string) []string {
	var out []string
	for _, f := range x.tree {
		if path.Dir(f.Path) != gen || !strings.HasSuffix(f.Path, ".go") {
			continue
		}
		b, err := os.ReadFile(path.Join(x.root, f.Path)) //nolint:gosec // a tracked path of the repository being drafted
		if err != nil {
			continue
		}
		for _, m := range quotedString.FindAllStringSubmatch(string(b), -1) {
			out = append(out, x.trackedPath(cwd, m[1])...)
		}
	}
	return out
}
