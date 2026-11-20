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

// The toolchain models. Each draft encodes what the toolchain is known to
// read (so the first traced run is not inputs-too-narrow), how a fresh clone
// gets its dependencies (installs run inside the traced command, so they are
// traced too), and the narrowest product that proves the build ran (the
// command clears it before tracing; a directory product would also clear
// the toolchain's cache). Each rule below came from a simulated repository
// that failed without it.

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"gopkg.in/yaml.v3"
)

const (
	scriptBuild = "build"
	pmPnpm      = "pnpm"
	pmYarn      = "yarn"
	pmNpm       = "npm"
)

// detector accumulates init's draft.
type detector struct {
	root, repo string
	tree       []TreeFile
	has        map[string]bool
	names      map[string]int
	d          Draft
}

// Detect drafts a policy from the tree's build roots. repo names the root
// directory's target when a build root sits at the top.
func Detect(root, repo string, tree []TreeFile) Draft {
	x := &detector{root: root, repo: repo, tree: tree, has: map[string]bool{}, names: map[string]int{}}
	for _, f := range tree {
		x.has[f.Path] = true
	}
	for _, f := range tree {
		dir := path.Dir(f.Path)
		if dependencyDir(dir) {
			continue
		}
		switch path.Base(f.Path) {
		case "go.mod":
			x.goModule(dir)
		case "package.json":
			x.nodePackage(dir)
		case "tsconfig.json":
			x.tsProject(dir)
		default:
			x.other(f.Path)
		}
	}
	if len(x.d.Policy.Targets) == 0 {
		x.fallback()
	}
	return x.d
}

// dependencyDir is a build root nested in a vendor/, node_modules/ or
// testdata/ tree: a dependency or a fixture, not a target.
func dependencyDir(dir string) bool {
	d := "/" + dir + "/"
	return strings.Contains(d, "/vendor/") || strings.Contains(d, "/node_modules/") || strings.Contains(d, "/testdata/")
}

// unique is a target name no target of the draft holds yet: base, else
// base-2, base-3, ... skipping every name already taken, suffixed or not.
// It is called before the command and product are built from the name, so
// they carry the name the target ends up with; add takes it (Codex, #18100).
func (x *detector) unique(base string) string {
	name := base
	for i := 2; x.names[name] > 0; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

// shq quotes s as one POSIX shell word. Every repository-derived value a
// drafted sh -c command carries goes through it: a tracked directory named
// $(touch marker) is a path, never a command (Codex, #18100).
func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (x *detector) add(t Target) {
	x.names[t.Name]++
	t.Inputs = dedupe(t.Inputs)
	x.d.Policy.Targets = append(x.d.Policy.Targets, t)
}

func (x *detector) ask(target, format string, a ...any) {
	x.d.Questions = append(x.d.Questions, Question{Target: target, Ask: fmt.Sprintf(format, a...)})
}

// rootFiles is those of names that exist at the repository root.
func (x *detector) rootFiles(names ...string) []string {
	var out []string
	for _, n := range names {
		if n != "" && x.has[n] {
			out = append(out, n)
		}
	}
	return out
}

// ownFiles is those of names that exist in dir or at the repository root: a
// standalone project reads its own lockfile and toolchain config, and the
// repository root's applies above it (Codex, #18100). Every target kind's
// sidecar inputs go through here, not rootFiles.
func (x *detector) ownFiles(dir string, names ...string) []string {
	var out []string
	for _, n := range names {
		if n != "" && dir != "." && dir != "" && x.has[under(dir, n)] {
			out = append(out, under(dir, n))
		}
	}
	return append(out, x.rootFiles(names...)...)
}

// globs is pattern under each of dirs.
func globs(dir string, patterns ...string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, under(dir, p))
	}
	return out
}

// --- Go ---------------------------------------------------------------

func (x *detector) goModule(dir string) {
	name := x.unique(targetName(dir, x.repo))
	if !goHasMain(x.root, dir, x.tree, x.has) {
		// A library builds nothing a product check can see. Its consumers
		// cover it through replace or go.work.
		x.ask(name, "%s is a library module (no main package), so it was not made a target: its consumers cover it through their replace directives or go.work", dir)
		return
	}
	// Go sources (go build opens _test.go files too) and the module files.
	inputs := globs(dir, "**/*.go", "go.mod", "go.sum")
	if x.has[under(dir, "vendor/modules.txt")] {
		inputs = append(inputs, under(dir, "vendor/modules.txt"))
	}
	inputs = append(inputs, goLocalReplaces(x.root, dir)...)
	if x.has["go.work"] {
		inputs = append(inputs, "go.work", "go.work.sum")
		for _, use := range goWorkUses(x.root) {
			inputs = append(inputs, globs(use, "**/*.go", "go.mod", "go.sum")...)
		}
	}
	// cgo: the C sources and headers the module compiles are inputs too.
	if x.hasUnder(dir, ".c", ".h", ".cc", ".cpp", ".hpp") {
		inputs = append(inputs, globs(dir, cSources...)...)
	}
	out := ".cilock/out/" + name
	build := "go -C " + shq(dir) + " build -o " + shq(relUp(dir)+out+"/") + " ./..."
	cmd := []string{"go", "-C", dir, scriptBuild, "-o", relUp(dir) + out + "/", "./..."}
	if goHasGenerate(x.root, dir, x.tree) {
		// Generated code the build needs is not committed: generate first,
		// inside the trace, so the generator's reads are inputs too.
		cmd = []string{"sh", "-c", "go -C " + shq(dir) + " generate ./... && " + build}
		x.ask(name, "%s has //go:generate directives, so the command runs go generate first: add the generators' inputs (.proto files, templates) to inputs if they live outside %s", dir, dir)
	}
	x.add(Target{Name: name, Inputs: x.existing(inputs), Command: cmd, Product: out})
	if x.has["Makefile"] || x.hasUnder("scripts", ".sh", ".py") || x.hasUnder("tools", ".sh", ".py") {
		x.ask(name, "if the Go build needs files a script or Makefile generates or fetches first (protobuf stubs, assets), put that step in the command before go build and its inputs in inputs: init only sees //go:generate")
	}
	x.ask(name, "the build writes to %s/ so the product is known; if a Makefile or Containerfile expects the binary elsewhere, change the command's -o and the product together", out)
}

var goWorkUse = regexp.MustCompile(`(?m)^\s*(?:use\s+)?(\.{1,2}(?:/[^\s)]*)?)\s*$`)

// goWorkUses is every module directory go.work names.
func goWorkUses(root string) []string {
	b, err := os.ReadFile(path.Join(root, "go.work")) //nolint:gosec // a tracked path of the repository being drafted
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range goWorkUse.FindAllStringSubmatch(string(b), -1) {
		if d := path.Clean(m[1]); !strings.HasPrefix(d, "..") {
			out = append(out, d)
		}
	}
	return out
}

// hasUnder reports whether a tracked file under dir has one of exts.
func (x *detector) hasUnder(dir string, exts ...string) bool {
	prefix := ""
	if dir != "." {
		prefix = dir + "/"
	}
	for _, f := range x.tree {
		if strings.HasPrefix(f.Path, prefix) && !dependencyDir(path.Dir(f.Path)) && slices.Contains(exts, path.Ext(f.Path)) {
			return true
		}
	}
	return false
}

var goGenerate = regexp.MustCompile(`(?m)^//go:generate `)

// goHasGenerate reports whether a Go file under dir carries a go:generate
// directive.
func goHasGenerate(root, dir string, tree []TreeFile) bool {
	prefix := ""
	if dir != "." {
		prefix = dir + "/"
	}
	for _, f := range tree {
		if !strings.HasPrefix(f.Path, prefix) || !strings.HasSuffix(f.Path, ".go") || dependencyDir(path.Dir(f.Path)) {
			continue
		}
		b, err := os.ReadFile(path.Join(root, f.Path)) //nolint:gosec // a tracked path of the repository being drafted
		if err == nil && goGenerate.Match(b) {
			return true
		}
	}
	return false
}

// existing drops literal (glob-free) inputs the tree lacks.
func (x *detector) existing(inputs []string) []string {
	return slices.DeleteFunc(inputs, func(p string) bool { return !strings.ContainsAny(p, "*?") && !x.has[p] })
}

// --- JavaScript --------------------------------------------------------

// installIn is the lockfile-exact install for the package manager, run in dir.
func installIn(manager, dir string, berry bool) string {
	switch {
	case manager == pmYarn && berry:
		// Yarn 2+ comes through corepack (the global yarn is often 1.x);
		// --immutable is its frozen install.
		return inDir(dir, "corepack yarn install --immutable")
	case manager == pmPnpm && dir == ".":
		return "pnpm install --frozen-lockfile"
	case manager == pmPnpm:
		return "pnpm --dir " + shq(dir) + " install --frozen-lockfile"
	case manager == pmYarn && dir == ".":
		return "yarn install --frozen-lockfile" // Yarn Classic ignores --immutable (Codex, #19081)
	case manager == pmYarn:
		return "yarn --cwd " + shq(dir) + " install --frozen-lockfile"
	case dir == ".":
		return "npm ci"
	default:
		return "npm ci --prefix " + shq(dir)
	}
}

// inDir runs cmd in dir, in a subshell so the commands after it still run at
// the repository root.
func inDir(dir, cmd string) string {
	if dir == "." || dir == "" {
		return cmd
	}
	return "(cd " + shq(dir) + " && " + cmd + ")"
}

// cdThen is cmd run in dir, for a command that is the whole sh -c script.
func cdThen(dir, cmd string) string {
	if dir == "." || dir == "" {
		return cmd
	}
	return "cd " + shq(dir) + " && " + cmd
}

// yarnBerry reports whether the Yarn in dir is Yarn 2+: a .yarnrc.yml there
// or at the root, or a packageManager naming yarn@2 or later. Classic and
// Berry freeze an install with different flags.
func (x *detector) yarnBerry(manager, dir string) bool {
	if manager != pmYarn {
		return false
	}
	if x.has[under(dir, ".yarnrc.yml")] || x.has[".yarnrc.yml"] {
		return true
	}
	p, _ := readPackageJSON(x.root, dir)
	v, ok := strings.CutPrefix(p.PackageManager, "yarn@")
	return ok && !strings.HasPrefix(v, "1.")
}

// nodeInstall is where the package in dir installs (the directory whose
// install provides its dependencies), that directory's lockfile and package
// manager, and the install command. The lockfile and manager are always the
// install directory's own: a workspace member installs at its workspace's
// root, wherever in the repository that workspace sits, and anything else
// installs in dir (Codex, #18100: the root's install was used for an
// unrelated root package, then for a workspace nested under ui/).
func (x *detector) nodeInstall(dir string) (installDir, lock, manager, install string) {
	installDir = x.installDir(dir)
	lock, manager = nodeLockIn(x.has, installDir)
	return installDir, lock, manager, installIn(manager, installDir, x.yarnBerry(manager, installDir))
}

// installDir is the directory whose install provides dir's dependencies: for
// a package.json in dir, the root of the nearest workspace that has dir as a
// member, else dir itself; for a directory with no package.json of its own
// (a tsconfig-only project), the nearest directory above it that has one.
func (x *detector) installDir(dir string) string {
	if dir == "." {
		return "."
	}
	if !x.has[under(dir, "package.json")] {
		for a := path.Dir(dir); ; a = path.Dir(a) {
			if x.has[under(a, "package.json")] {
				// The enclosing package installs wherever it does: a
				// workspace member at its workspace's root (Codex, #19081).
				return x.installDir(a)
			}
			if a == "." {
				return dir
			}
		}
	}
	if ws, ok := x.workspaceOf(dir); ok {
		return ws
	}
	return dir
}

// workspaceOf is the nearest directory above dir whose workspace (its
// package.json "workspaces" or pnpm-workspace.yaml) has dir as a member.
func (x *detector) workspaceOf(dir string) (string, bool) {
	for a := path.Dir(dir); ; a = path.Dir(a) {
		rel := dir
		if a != "." {
			rel = strings.TrimPrefix(dir, a+"/")
		}
		if (x.has[under(a, "package.json")] || x.has[under(a, "pnpm-workspace.yaml")]) && workspaceMember(workspaceGlobs(x.root, a), rel) {
			return a, true
		}
		if a == "." {
			return "", false
		}
	}
}

// workspaceGlobs is the package patterns of the workspace rooted at dir,
// relative to dir: package.json's "workspaces" (an array, or yarn's
// {"packages": [...]}) and pnpm-workspace.yaml's packages. Empty when dir is
// no workspace root.
func workspaceGlobs(root, dir string) []string {
	var out []string
	if b, err := os.ReadFile(path.Join(root, dir, "package.json")); err == nil { //nolint:gosec // a tracked path of the repository being drafted
		out = append(out, packageJSONWorkspaces(b)...)
	}
	if b, err := os.ReadFile(path.Join(root, dir, "pnpm-workspace.yaml")); err == nil { //nolint:gosec // a tracked path of the repository being drafted
		var y struct {
			Packages []string `yaml:"packages"`
		}
		if yaml.Unmarshal(b, &y) == nil {
			out = append(out, y.Packages...)
		}
	}
	return out
}

// packageJSONWorkspaces is a package.json's "workspaces": an array, or
// yarn's {"packages": [...]}.
func packageJSONWorkspaces(b []byte) []string {
	var m struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(b, &m) != nil || len(m.Workspaces) == 0 {
		return nil
	}
	var list []string
	if json.Unmarshal(m.Workspaces, &list) == nil {
		return list
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(m.Workspaces, &obj) == nil {
		return obj.Packages
	}
	return nil
}

// workspaceMember reports whether dir matches the workspace patterns: some
// pattern matches it and no later "!" pattern excludes it.
func workspaceMember(patterns []string, dir string) bool {
	member := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(p, "!"), "./"), "/")
		if globMatch(strings.Split(p, "/"), strings.Split(dir, "/")) {
			member = !neg
		}
	}
	return member
}

// globMatch matches path segments against pattern segments, where "**"
// matches any number of segments and every other segment is a path.Match
// pattern.
func globMatch(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if globMatch(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	return err == nil && ok && globMatch(pat[1:], segs[1:])
}

// jsInputs is what the install in installDir and the build of dir read:
// every package.json (an install resolves the whole workspace), the
// lockfile, and the manager's config in installDir and at the root.
func (x *detector) jsInputs(dir, installDir, lock string) []string {
	in := []string{under(dir, "**"), "**/package.json"}
	if dir != installDir {
		// A workspace install hoists dependencies to its root node_modules.
		// The build reads them, and a read outside the globs refuses reuse
		// (per-target-trace-policy.md, inputs-too-narrow); covering it puts
		// any tracked file there in the digest.
		in = append(in, under(installDir, "node_modules/**"))
	}
	if lock != "" {
		in = append(in, lock)
	}
	in = append(in, x.ownFiles(installDir, "pnpm-workspace.yaml", ".npmrc", ".yarnrc.yml", "tsconfig.base.json", "tsconfig.json")...)
	for _, d := range dedupe([]string{installDir, "."}) {
		if x.has[under(d, ".yarnrc.yml")] {
			in = append(in, under(d, ".yarn/**"))
		}
	}
	return in
}

func (x *detector) nodePackage(dir string) {
	scripts, isWorkspaceRoot := nodeScripts(x.root, dir)
	if isWorkspaceRoot {
		// A workspace root's build usually orchestrates its packages, which
		// are targets of their own. When it has a build script that may
		// also produce an application, say so: a silently missing target
		// is never checked (Codex, #19081).
		if slices.Contains(scripts, scriptBuild) {
			x.ask(targetName(dir, x.repo), "the workspace root %s has a build script and was not made a target: if it builds an application of its own (not only its packages), add a target for it with that application's product", under(dir, "package.json"))
		}
		return
	}
	if !slices.Contains(scripts, scriptBuild) {
		x.ask(targetName(dir, x.repo), "%s/package.json has no build script, so it was not made a target: add one if it ships an artifact", dir)
		return
	}
	name := x.unique(targetName(dir, x.repo))
	pkg := nodePackageName(x.root, dir)
	installDir, lock, manager, install := x.nodeInstall(dir)
	if installDir == dir {
		pkg = "" // a standalone project: no workspace to filter or orchestrate
	}
	build, install, extra := x.nodeBuild(name, dir, installDir, pkg, manager, install)
	inputs := append(x.jsInputs(dir, installDir, lock), extra...)
	x.add(Target{Name: name, Inputs: inputs, Command: []string{"sh", "-c", install + " && " + build}, Product: under(dir, "dist")})
	x.ask(name, "the product of %s was guessed as %s/dist: confirm where its build writes", dir, dir)
	if lock == "" {
		x.ask(name, "no lockfile for %s: an install without one resolves different dependencies on every run, so the trace is not reproducible", dir)
	}
}

// nodeBuild is the build command for the package in dir, the install it
// needs when that differs from install, and the inputs it reads beyond the
// package's own. A workspace member's filtered build runs at its workspace's
// root, installDir.
func (x *detector) nodeBuild(name, dir, installDir, pkg, manager, install string) (build, inst string, extra []string) {
	berry := x.yarnBerry(manager, installDir)
	switch {
	case x.has[under(installDir, "turbo.json")] && pkg != "":
		// turbo builds pkg's workspace dependencies first (pkg...).
		return inDir(installDir, "npx --no-install turbo run build --filter="+shq(pkg+"...")), install, append([]string{under(installDir, "turbo.json")}, x.workspaceDepInputs(pkg)...)
	case manager == pmPnpm && pkg != "":
		// pkg... selects the package and its workspace dependencies, built
		// in dependency order: a fresh clone has none of their dist/.
		return inDir(installDir, "pnpm --filter "+shq(pkg+"...")+" run build"), install, x.workspaceDepInputs(pkg)
	case berry && pkg != "":
		// Yarn 2+ comes through corepack; the global yarn is often 1.x.
		return inDir(installDir, "corepack yarn workspaces foreach -Rt --from "+shq(pkg)+" run build"), install, x.workspaceDepInputs(pkg)
	case manager == pmYarn:
		return "yarn --cwd " + shq(dir) + " build", install, nil
	case manager == pmPnpm:
		return "pnpm --dir " + shq(dir) + " run build", install, nil
	}
	if dir != installDir {
		x.ask(name, "npm runs one workspace's build without building the workspaces it depends on: if %s imports another workspace's dist/, build those first in the command", dir)
	}
	return "npm --prefix " + shq(dir) + " run build", install, nil
}

// workspaceDepInputs covers the sources of every workspace package pkg
// depends on, transitively: a command that builds its dependencies first
// reads their sources too.
func (x *detector) workspaceDepInputs(pkg string) []string {
	byName := map[string]string{} // package name -> dir
	deps := map[string][]string{} // package name -> its dependency names
	for _, f := range x.tree {
		if path.Base(f.Path) != "package.json" || dependencyDir(path.Dir(f.Path)) {
			continue
		}
		b, err := os.ReadFile(path.Join(x.root, f.Path)) //nolint:gosec // a tracked path of the repository being drafted
		if err != nil {
			continue
		}
		var m struct {
			Name            string            `json:"name"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(b, &m) != nil || m.Name == "" {
			continue
		}
		byName[m.Name] = path.Dir(f.Path)
		for d := range m.Dependencies {
			deps[m.Name] = append(deps[m.Name], d)
		}
		for d := range m.DevDependencies {
			deps[m.Name] = append(deps[m.Name], d)
		}
	}
	var out []string
	seen := map[string]bool{pkg: true}
	queue := []string{pkg}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, d := range deps[cur] {
			dir, inWorkspace := byName[d]
			if !inWorkspace || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, under(dir, "**"))
			queue = append(queue, d)
		}
	}
	slices.Sort(out)
	return out
}

// tsProject drafts a TypeScript project that has a tsconfig.json but no
// package.json build script of its own.
func (x *detector) tsProject(dir string) {
	if dir == "." || x.has[under(dir, "package.json")] {
		return // the root config, or a package nodePackage handles
	}
	name := x.unique(targetName(dir, x.repo))
	installDir, lock, manager, install := x.nodeInstall(dir)
	// The compiler runs from the package that owns the project (the nearest
	// package.json above it): pnpm and Yarn PnP resolve a dependency only
	// from the package that declares it (Codex, #19081).
	runDir := installDir
	for a := path.Dir(dir); ; a = path.Dir(a) {
		if x.has[under(a, "package.json")] {
			runDir = a
			break
		}
		if a == "." {
			break
		}
	}
	x.add(Target{Name: name, Inputs: x.jsInputs(dir, installDir, lock), Command: []string{"sh", "-c", install + " && " + x.tscIn(manager, installDir, runDir, dir)}, Product: under(dir, "dist")})
	x.ask(name, "%s has a tsconfig.json and no build script: the product was guessed as %s/dist; set it to the config's outDir", dir, dir)
}

// tscIn runs the TypeScript compiler on project through the manager that
// installed it in installDir, from runDir, the package that owns project:
// under Yarn Plug'n'Play there is no node_modules/.bin, and npx without
// --no-install fetches the unrelated "tsc" package when the compiler is not
// where it looks (Codex, #18100).
func (x *detector) tscIn(manager, installDir, runDir, project string) string {
	rel := "."
	if project != runDir {
		rel = strings.TrimPrefix(project, runDir+"/")
		if runDir == "." {
			rel = project
		}
	}
	run := "npx --no-install tsc"
	switch {
	case manager == pmPnpm:
		run = "pnpm exec tsc"
	case x.yarnBerry(manager, installDir):
		run = "corepack yarn tsc"
	case manager == pmYarn:
		run = "yarn tsc"
	}
	return "cd " + shq(runDir) + " && " + run + " -p " + shq(rel)
}

// --- everything else ----------------------------------------------------

var cSources = []string{"**/*.c", "**/*.cc", "**/*.cpp", "**/*.cxx", "**/*.h", "**/*.hh", "**/*.hpp", "**/*.hxx", "**/*.inc"}

// other drafts the build roots of every other ecosystem p names.
func (x *detector) other(p string) {
	dir := path.Dir(p)
	nested := func(rootFile string) bool { return dir != "." && x.has[rootFile] }
	name := x.unique(targetName(dir, x.repo))
	switch path.Base(p) {
	case "Cargo.toml":
		x.cargo(dir, name)
	case "pom.xml":
		if !nested("pom.xml") { // a module of the root aggregator is built by it
			x.add(Target{Name: name, Inputs: append(globs(dir, "**/pom.xml", "**/src/main/**"), x.ownFiles(dir, ".mvn/maven.config", ".mvn/jvm.config")...),
				Command: []string{"mvn", "-q", "-B", "-f", under(dir, "pom.xml"), "package", "-DskipTests"}, Product: under(dir, "target")})
			x.ask(name, "name the jar that ships (target/<artifactId>-<version>.jar) as the product: clearing all of target/ makes every run a full rebuild")
		}
	case "settings.gradle", "settings.gradle.kts":
		x.add(Target{Name: name, Inputs: append(globs(dir, "**/*.gradle", "**/*.gradle.kts", "gradle/**", "**/src/main/**"), x.ownFiles(dir, "gradle.properties")...),
			Command: []string{"gradle", "-p", dir, scriptBuild, "-x", "test", "--no-daemon"}, Product: under(dir, scriptBuild)})
		x.ask(name, "name the archive that ships (build/libs/<name>.jar) as the product; keep --no-daemon or the tracer sees only the client")
	case "pyproject.toml":
		// Build backends read .gitignore to decide what ships.
		x.add(Target{Name: name, Inputs: append([]string{under(dir, "**")}, x.ownFiles(dir, "uv.lock", ".gitignore")...),
			Command: []string{"uv", scriptBuild, "--out-dir", under(dir, "dist"), dir}, Product: under(dir, "dist")})
	case "CMakeLists.txt":
		if !nested("CMakeLists.txt") { // added by the root project
			bdir := ".cilock/cmake/" + name
			x.add(Target{Name: name, Inputs: append(globs(dir, "**/CMakeLists.txt", "**/*.cmake"), globs(dir, cSources...)...),
				Command: []string{"sh", "-c", "cmake -S " + shq(dir) + " -B " + shq(bdir) + " && cmake --build " + shq(bdir)}, Product: bdir})
			x.ask(name, "name the artifact under %s that ships as the product: clearing the whole build directory throws away the incremental build", bdir)
		}
	case "Dockerfile", "Containerfile":
		image := x.unique(name + "-image")
		x.add(Target{Name: image, Inputs: []string{under(dir, "**")},
			Command: []string{"sh", "-c", "mkdir -p .cilock/out && buildah build -f " + shq(p) + " --iidfile " + shq(".cilock/out/"+image+".iid") + " " + shq(dir)},
			Product: ".cilock/out/" + image + ".iid"})
		x.ask(image, "if the Containerfile COPYs another target's product, add that target to depends; add to inputs whatever it COPYs from outside %s", dir)
	case "WORKSPACE", "MODULE.bazel":
		x.add(Target{Name: name, Inputs: []string{under(dir, "**")}, Command: []string{"bazel", scriptBuild, "//..."}, Product: "bazel-bin"})
		x.ask(name, "Bazel builds in its server and writes into its cache: the tracer sees only the client. Not supported by this prototype")
	}
}

// cargoManifest is what drafting reads from a Cargo.toml, parsed as TOML.
type cargoManifest struct {
	Package *struct {
		Name     string `toml:"name"`
		Autobins *bool  `toml:"autobins"`
	} `toml:"package"`
	Workspace *struct {
		Members []string `toml:"members"`
		Exclude []string `toml:"exclude"`
	} `toml:"workspace"`
	Bin []struct {
		Name string `toml:"name"`
		Path string `toml:"path"`
	} `toml:"bin"`
}

func (x *detector) cargoManifest(dir string) (cargoManifest, bool) {
	var m cargoManifest
	b, err := os.ReadFile(path.Join(x.root, dir, "Cargo.toml")) //nolint:gosec // a tracked path of the repository being drafted
	if err != nil || toml.Unmarshal(b, &m) != nil {
		return cargoManifest{}, false
	}
	return m, true
}

// cargoBins is the binaries the package in dir builds: its [[bin]] targets
// and, unless autobins = false, the ones cargo discovers (src/main.rs named
// for the package, src/bin/<name>.rs, src/bin/<name>/main.rs) that no
// explicit [[bin]] already claims by name or path. A library has none.
func (x *detector) cargoBins(dir string, m cargoManifest) []string {
	var bins []string
	names, paths := map[string]bool{}, map[string]bool{}
	for _, b := range m.Bin {
		if b.Name != "" {
			bins = append(bins, b.Name)
			names[b.Name] = true
		}
		if b.Path != "" {
			paths[path.Clean(b.Path)] = true
		}
	}
	if m.Package == nil || (m.Package.Autobins != nil && !*m.Package.Autobins) {
		slices.Sort(bins)
		return slices.Compact(bins)
	}
	infer := func(rel, name string) {
		if !paths[rel] && !names[name] {
			bins = append(bins, name)
		}
	}
	if x.has[under(dir, "src/main.rs")] {
		infer("src/main.rs", m.Package.Name)
	}
	for rel, name := range x.srcBins(dir) {
		infer(rel, name)
	}
	slices.Sort(bins)
	return slices.Compact(bins)
}

// srcBins is the binaries cargo discovers under dir's src/bin, by their path
// relative to dir: src/bin/<name>.rs and src/bin/<name>/main.rs.
func (x *detector) srcBins(dir string) map[string]string {
	out := map[string]string{}
	binDir := under(dir, "src/bin/")
	for _, f := range x.tree {
		rest, ok := strings.CutPrefix(f.Path, binDir)
		if !ok {
			continue
		}
		n, ok := strings.CutSuffix(rest, "/main.rs")
		if !ok {
			n, ok = strings.CutSuffix(rest, ".rs")
		}
		if ok && !strings.Contains(n, "/") {
			out["src/bin/"+rest] = n
		}
	}
	return out
}

// cargoWorkspaceOf is the nearest directory above dir whose Cargo.toml has a
// [workspace] that dir is a member of: matched by members and not under an
// exclude. cargo build at that root with --workspace builds dir's package.
func (x *detector) cargoWorkspaceOf(dir string) (string, bool) {
	for a := path.Dir(dir); dir != "."; a = path.Dir(a) {
		if m, ok := x.cargoManifest(a); ok && m.Workspace != nil {
			rel := dir
			if a != "." {
				rel = strings.TrimPrefix(dir, a+"/")
			}
			return a, cargoMember(m.Workspace.Members, m.Workspace.Exclude, rel)
		}
		if a == "." {
			break
		}
	}
	return "", false
}

// cargoMember reports whether rel is a workspace member: some members glob
// matches it and no exclude names it or a directory above it.
func cargoMember(members, exclude []string, rel string) bool {
	segs := strings.Split(rel, "/")
	for _, e := range exclude {
		e = strings.TrimSuffix(strings.TrimPrefix(e, "./"), "/")
		for i := 1; i <= len(segs); i++ {
			if strings.Join(segs[:i], "/") == e {
				return false
			}
		}
	}
	return workspaceMember(members, rel)
}

// cargoBin is one binary a cargo build writes, and the package it is in.
type cargoBin struct{ pkg, name string }

// cargoBuilt is every binary cargo build in dir writes: the package's own
// and, for a workspace root, each member's.
func (x *detector) cargoBuilt(dir string, m cargoManifest) []cargoBin {
	bins := x.packageBins(dir, m)
	if m.Workspace == nil {
		return bins
	}
	for _, f := range x.tree {
		d := path.Dir(f.Path)
		if path.Base(f.Path) != "Cargo.toml" || d == dir || dependencyDir(d) {
			continue
		}
		if ws, member := x.cargoWorkspaceOf(d); member && ws == dir {
			mm, _ := x.cargoManifest(d)
			bins = append(bins, x.packageBins(d, mm)...)
		}
	}
	return bins
}

// packageBins is cargoBins with the package's name, none for a manifest
// with no [package].
func (x *detector) packageBins(dir string, m cargoManifest) []cargoBin {
	if m.Package == nil {
		return nil
	}
	var out []cargoBin
	for _, b := range x.cargoBins(dir, m) {
		out = append(out, cargoBin{m.Package.Name, b})
	}
	return out
}

// cargo drafts the crate or workspace whose manifest is in dir. A workspace
// member is built by its workspace's target; a workspace root builds every
// member (--workspace: without it cargo builds only the root package). The
// product is a binary the command builds; a crate with none (a library) is
// no target, and a build with several asks which one ships (Codex, #18100).
func (x *detector) cargo(dir, name string) {
	if _, member := x.cargoWorkspaceOf(dir); member {
		return
	}
	manifest := under(dir, "Cargo.toml")
	m, ok := x.cargoManifest(dir)
	bins := x.cargoBuilt(dir, m)
	// cargo runs in dir: rustup picks the toolchain and cargo finds
	// .cargo/config.toml from the working directory, not --manifest-path
	// (Codex, #19081).
	// --locked: a missing or stale Cargo.lock fails the build instead of
	// resolving dependencies afresh (Codex, #19081).
	build := "cargo build --release --locked"
	if m.Workspace != nil {
		build = "cargo build --release --locked --workspace"
	}
	product := under(dir, "target/release")
	cmd := []string{"sh", "-c", cdThen(dir, build)}
	switch {
	case ok && len(bins) == 0:
		x.ask(name, "%s builds no binary (a library crate): it was not made a target; its consumers cover it", manifest)
		return
	case len(bins) == 1:
		product = under(dir, "target/release/"+bins[0].name)
		// An up-to-date cargo only hard-links the binary from deps/, which
		// is no write of the product. Cleaning this one package (never the
		// dependency cache) makes the traced run compile and link it.
		cmd = []string{"sh", "-c", cdThen(dir, "cargo clean --release --locked -p "+shq(bins[0].pkg)+" && "+build)}
	case ok:
		product = under(dir, "target/release/"+bins[0].name)
		x.ask(name, "%s builds several binaries: the product was guessed as %s; name the one that ships, and clean its package before building (cargo clean --release -p <package>)", manifest, product)
	default:
		x.ask(name, "%s could not be read: name the binary that ships (target/release/<bin>) as the product, and clean its package before building (cargo clean --release -p <package>); clearing target/release throws away the dependency cache", manifest)
	}
	if x.hasUnder(dir, ".rs") && slices.ContainsFunc(x.tree, func(f TreeFile) bool {
		return path.Base(f.Path) == "build.rs" && strings.HasPrefix(f.Path, under(dir, ""))
	}) {
		x.ask(name, "a build.rs runs inside the build and can read any file: add the files it reads (rerun-if-changed paths, schemas, VERSION) to inputs, or the first trace is inputs-too-narrow")
	}
	x.add(Target{Name: name, Inputs: append(globs(dir, "**/*.rs", "**/Cargo.toml", "**/build.rs"), x.ownFiles(dir, "Cargo.lock", "rust-toolchain.toml", "rust-toolchain", ".cargo/config.toml", ".gitignore")...),
		Command: cmd, Product: product})
}

func (x *detector) fallback() {
	name := x.unique(targetName(".", x.repo))
	if x.has["Makefile"] || x.has["makefile"] {
		x.add(Target{Name: name, Inputs: []string{"**"}, Command: []string{"make"}, Product: "<set the product>"})
		x.ask(name, "only a Makefile was found: name what `make` produces as the product (cilock build run clears it before tracing, so an up-to-date make still relinks it), and narrow the inputs from ** to what make reads")
		return
	}
	x.ask("", "no build root found (go.mod, package.json, tsconfig.json, Cargo.toml, pom.xml, settings.gradle, pyproject.toml, CMakeLists.txt, Dockerfile, MODULE.bazel, Makefile)")
}
