// jade:ring local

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

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The toolchain models encode what each simulated repository needed: a JS
// install inside the traced command and every package.json as an input, a
// cargo binary (not target/release) as the product, a tsconfig-only package
// as a target, vendor/modules.txt for a vendored module, and no target for a
// library-only Go module.
func TestDetectToolchainModels(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"pnpm-lock.yaml":               "",
		"pnpm-workspace.yaml":          "packages: ['packages/*']\n",
		"package.json":                 `{"name":"ws","private":true}`,
		"packages/web/package.json":    `{"name":"web","scripts":{"build":"vite build"}}`,
		"packages/shared/package.json": `{"name":"shared"}`,
		"admin/tsconfig.json":          "{}",
		"svc/go.mod":                   "module example.com/svc\n",
		"svc/main.go":                  "package main\nfunc main(){}\n",
		"svc/vendor/modules.txt":       "",
		"lib/go.mod":                   "module example.com/lib\n",
		"lib/lib.go":                   "package lib\n",
		"tool/Cargo.toml":              "[package]\nname = \"wordcount\"\nversion = \"0.1.0\"\n",
		"tool/src/main.rs":             "fn main(){}\n",
	}
	tree := make([]TreeFile, 0, len(files))
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		tree = append(tree, TreeFile{Path: p, Blob: "b"})
	}
	d := Detect(root, "mono", tree)
	got := map[string]Target{}
	for _, tg := range d.Policy.Targets {
		got[tg.Name] = tg
	}
	if _, ok := got["lib"]; ok {
		t.Error("a library-only Go module became a target")
	}
	web := got["packages-web"]
	if cmd := strings.Join(web.Command, " "); !strings.HasPrefix(cmd, "sh -c pnpm install --frozen-lockfile && ") {
		t.Errorf("web does not install before building: %q", cmd)
	}
	if !slices.Contains(web.Inputs, "**/package.json") || !slices.Contains(web.Inputs, "pnpm-lock.yaml") {
		t.Errorf("web inputs miss what a workspace install reads: %v", web.Inputs)
	}
	if p := got["tool"].Product; p != "tool/target/release/wordcount" {
		t.Errorf("cargo product %q, want the binary", p)
	}
	if _, ok := got["admin"]; !ok {
		t.Error("a tsconfig-only package got no target")
	}
	if !slices.Contains(got["svc"].Inputs, "svc/vendor/modules.txt") {
		t.Errorf("a vendored module misses vendor/modules.txt: %v", got["svc"].Inputs)
	}
}

// Round-2 simulation fixes: a pnpm workspace package builds its workspace
// dependencies first, cargo cleans its own package so a no-op build still
// writes the binary, cgo modules cover their C sources, go:generate runs
// before the build, and an image build creates its output directory.
func TestDetectRound2Models(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"pnpm-lock.yaml":            "",
		"pnpm-workspace.yaml":       "packages: ['packages/*']\n",
		"package.json":              `{"name":"ws","private":true}`,
		"packages/app/package.json": `{"name":"@ws/app","scripts":{"build":"tsc"},"dependencies":{"@ws/lib":"workspace:*","left-pad":"1.0.0"}}`,
		"packages/lib/package.json": `{"name":"@ws/lib","scripts":{"build":"tsc"}}`,
		"tool/Cargo.toml":           "[package]\nname = \"wordcount\"\n",
		"tool/src/main.rs":          "fn main(){}\n",
		"cg/go.mod":                 "module example.com/cg\n",
		"cg/main.go":                "package main\n//go:generate protoc --go_out=. api.proto\nfunc main(){}\n",
		"cg/csrc/lib.c":             "int f(void){return 1;}\n",
		"img/Containerfile":         "FROM scratch\n",
	}
	tree := make([]TreeFile, 0, len(files))
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		tree = append(tree, TreeFile{Path: p, Blob: "b"})
	}
	got := map[string]Target{}
	for _, tg := range Detect(root, "mono", tree).Policy.Targets {
		got[tg.Name] = tg
	}
	if cmd := strings.Join(got["packages-app"].Command, " "); !strings.Contains(cmd, "pnpm --filter '@ws/app...' run build") {
		t.Errorf("app does not build its workspace dependencies first: %q", cmd)
	}
	// The hoisted root node_modules is read by the build; covering it is what
	// lets the evaluator reuse the trace.
	if in := got["packages-app"].Inputs; !slices.Contains(in, "node_modules/**") {
		t.Errorf("app does not cover the hoisted node_modules it reads: %v", in)
	}
	if in := got["packages-app"].Inputs; !slices.Contains(in, "packages/lib/**") || slices.Contains(in, "left-pad/**") {
		t.Errorf("app must cover the workspace package it builds first, and nothing from the registry: %v", in)
	}
	if _, ok := got["mono"]; ok {
		t.Error("the workspace root became a target")
	}
	if cmd := strings.Join(got["tool"].Command, " "); !strings.Contains(cmd, "cargo clean --release --locked -p 'wordcount'") {
		t.Errorf("cargo does not clean its own package before building: %q", cmd)
	}
	cg := got["cg"]
	if !slices.Contains(cg.Inputs, "cg/**/*.c") {
		t.Errorf("a cgo module misses its C sources: %v", cg.Inputs)
	}
	if cmd := strings.Join(cg.Command, " "); !strings.Contains(cmd, "go -C 'cg' generate ./... && go -C 'cg' build") {
		t.Errorf("go:generate does not run before the build: %q", cmd)
	}
	if cmd := strings.Join(got["img-image"].Command, " "); !strings.HasPrefix(cmd, "sh -c mkdir -p .cilock/out && buildah build") {
		t.Errorf("the image build does not create its output directory: %q", cmd)
	}
}

// A standalone Node project in a subdirectory, with no package.json at the
// root, installs from its own lockfile in its own directory: an install at
// the root finds no package.json and fails before the build (Codex, #18100).
func TestDetectStandaloneNodeProjectInstallsInItsDirectory(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"web/package.json":      `{"name":"web","scripts":{"build":"vite build"}}`,
		"web/package-lock.json": "{}",
		"app/package.json":      `{"name":"app","scripts":{"build":"tsc"}}`,
		"app/pnpm-lock.yaml":    "",
		"adm/tsconfig.json":     "{}",
		"adm/yarn.lock":         "",
	}
	tree := make([]TreeFile, 0, len(files))
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		tree = append(tree, TreeFile{Path: p, Blob: "b"})
	}
	d := Detect(root, "mono", tree)
	got := map[string]string{}
	for _, tg := range d.Policy.Targets {
		got[tg.Name] = strings.Join(tg.Command, " ")
	}
	want := map[string]string{
		"web": "sh -c npm ci --prefix 'web' && npm --prefix 'web' run build",
		"app": "sh -c pnpm --dir 'app' install --frozen-lockfile && pnpm --dir 'app' run build",
		// The compiler runs through the manager that installed it, where it
		// installed it (Yarn Plug'n'Play has no node_modules/.bin).
		"adm": "sh -c yarn --cwd 'adm' install --frozen-lockfile && cd 'adm' && yarn tsc -p '.'",
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
	for _, q := range d.Questions {
		if strings.Contains(q.Ask, "no lockfile") {
			t.Errorf("a project with its own lockfile was asked about one: %s", q.Ask)
		}
	}
}

// A root package.json that is not a workspace containing web/ does not make
// web/ part of the root install: an independent project with its own
// lockfile installs in its own directory, and only workspace members use
// the root's install and filter (Codex, #18100).
func TestDetectIndependentProjectBesideARootPackage(t *testing.T) {
	cases := map[string]map[string]string{
		"root tooling package": {
			"package.json":          `{"name":"tooling","private":true,"devDependencies":{"prettier":"3.0.0"}}`,
			"package-lock.json":     "{}",
			"web/package.json":      `{"name":"web","scripts":{"build":"vite build"}}`,
			"web/package-lock.json": "{}",
		},
		"workspace that leaves web out": {
			"package.json":            `{"name":"ws","private":true,"workspaces":["packages/*","!packages/old"]}`,
			"package-lock.json":       "{}",
			"packages/a/package.json": `{"name":"a","scripts":{"build":"tsc"}}`,
			"web/package.json":        `{"name":"web","scripts":{"build":"vite build"}}`,
			"web/package-lock.json":   "{}",
		},
	}
	for label, files := range cases {
		t.Run(label, func(t *testing.T) {
			d := Detect(draftTree(t, files))
			got := map[string]Target{}
			for _, tg := range d.Policy.Targets {
				got[tg.Name] = tg
			}
			web := got["web"]
			if cmd, want := strings.Join(web.Command, " "), "sh -c npm ci --prefix 'web' && npm --prefix 'web' run build"; cmd != want {
				t.Errorf("web: %q, want %q", cmd, want)
			}
			if !slices.Contains(web.Inputs, "web/package-lock.json") || slices.Contains(web.Inputs, "package-lock.json") || slices.Contains(web.Inputs, "node_modules/**") {
				t.Errorf("web must be bound to its own lockfile, not the root's or a hoisted node_modules: %v", web.Inputs)
			}
			if a, ok := got["packages-a"]; ok {
				if cmd := strings.Join(a.Command, " "); !strings.HasPrefix(cmd, "sh -c npm ci && ") {
					t.Errorf("a workspace member installs at the root: %q", cmd)
				}
			}
		})
	}
}

func TestWorkspaceMember(t *testing.T) {
	for _, c := range []struct {
		pats []string
		dir  string
		want bool
	}{
		{[]string{"packages/*"}, "packages/web", true},
		{[]string{"packages/*"}, "packages/web/sub", false},
		{[]string{"./apps/**"}, "apps/x/y", true},
		{[]string{"packages/*", "!packages/old"}, "packages/old", false},
		{[]string{"web/"}, "web", true},
		{nil, "web", false},
	} {
		if got := workspaceMember(c.pats, c.dir); got != c.want {
			t.Errorf("workspaceMember(%q, %q) = %v, want %v", c.pats, c.dir, got, c.want)
		}
	}
}

// go build ./... skips testdata/, vendor/, _ and . directories and nested
// modules, so a main package only there is no product: the module is a
// library, not a target whose command builds nothing (Codex, #18100).
func TestDetectGoMainOnlyWhereBuildSkipsIsALibrary(t *testing.T) {
	// Every way go build ./... leaves a main file out: by directory
	// (testdata/, vendor/, _ or . prefixes, a nested module), by build
	// constraint (//go:build ignore, the legacy // +build ignore form) and by
	// a GOOS/GOARCH name suffix no platform builds together (Codex, #18100
	// and #19081, one way at a time).
	skipped := map[string]string{
		"testdata/main.go":             "package main\nfunc main(){}\n",
		"vendor/example.com/x/main.go": "package main\nfunc main(){}\n",
		"_tools/main.go":               "package main\nfunc main(){}\n",
		".hidden/main.go":              "package main\nfunc main(){}\n",
		"nested/main.go":               "package main\nfunc main(){}\n",
		"gen.go":                       "//go:build ignore\n\npackage main\nfunc main(){}\n",
		"gen_legacy.go":                "// +build ignore\n\npackage main\nfunc main(){}\n",
		"gen_plan9_wasm.go":            "package main\nfunc main(){}\n",
		"tool/main_test.go":            "package main\n",
	}
	for file, body := range skipped {
		files := map[string]string{
			"lib/go.mod":  "module example.com/lib\n",
			"lib/lib.go":  "package lib\n",
			"lib/" + file: body,
		}
		if strings.HasPrefix(file, "nested/") {
			files["lib/nested/go.mod"] = "module example.com/nested\n"
		}
		for _, tg := range Detect(draftTree(t, files)).Policy.Targets {
			if tg.Name == "lib" {
				t.Errorf("a main package only in lib/%s, which go build ./... skips, made lib a target: %+v", file, tg)
			}
		}
	}
	files := map[string]string{
		"svc/go.mod":          "module example.com/svc\n",
		"svc/cmd/svc/main.go": "package main\nfunc main(){}\n",
	}
	found := false
	for _, tg := range Detect(draftTree(t, files)).Policy.Targets {
		found = found || tg.Name == "svc"
	}
	if !found {
		t.Error("a main package in an ordinary subdirectory is a target")
	}
}

// draftTree writes files under a temporary root and returns Detect's
// arguments for it.
func draftTree(t *testing.T, files map[string]string) (string, string, []TreeFile) {
	t.Helper()
	root := t.TempDir()
	tree := make([]TreeFile, 0, len(files))
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		tree = append(tree, TreeFile{Path: p, Blob: "b"})
	}
	return root, "mono", tree
}

// A script value may hold a brace or a quote; the manifest is read as JSON,
// so the build script after it is still found (Codex, #18100).
func TestNodeScriptsReadsJSON(t *testing.T) {
	root := t.TempDir()
	pkg := `{"name":"web","scripts":{"test":"echo }","lint":"x \"{\"","build":"vite build"},"repository":{"name":"other"}}`
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(pkg), 0o600); err != nil {
		t.Fatal(err)
	}
	scripts, ws := nodeScripts(root, ".")
	if !slices.Contains(scripts, "build") || ws {
		t.Fatalf("scripts %v workspace %v, want build found and no workspace", scripts, ws)
	}
	if got := nodePackageName(root, "."); got != "web" {
		t.Fatalf("name %q, want web", got)
	}
}

// A TypeScript project runs its compiler through the manager that installed
// it: pnpm exec, Yarn 2+ through corepack, npx only with --no-install.
func TestTscRunsThroughTheInstallingManager(t *testing.T) {
	x := &detector{has: map[string]bool{"ui/.yarnrc.yml": true}}
	for _, c := range []struct{ manager, installDir, project, want string }{
		{pmPnpm, ".", "libs/a", "cd '.' && pnpm exec tsc -p 'libs/a'"},
		{pmYarn, "ui", "ui", "cd 'ui' && corepack yarn tsc -p '.'"},
		{pmYarn, "adm", "adm", "cd 'adm' && yarn tsc -p '.'"},
		{"npm", ".", "tools", "cd '.' && npx --no-install tsc -p 'tools'"},
	} {
		if got := x.tscIn(c.manager, c.installDir, c.installDir, c.project); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.manager, c.project, got, c.want)
		}
	}
}

// Every standalone project kind covers the sidecar files (lockfile,
// toolchain pin, build config) that sit in its own directory: a build reads
// the lockfile beside its manifest, not only one at the repository root.
// Swept over each kind's sidecars, not one ecosystem at a time (Codex,
// #18100: the Node lockfile was fixed in round 2, Cargo.lock came back in
// round 7).
func TestEveryStandaloneProjectKindCoversItsOwnSidecarFiles(t *testing.T) {
	cases := []struct {
		manifest string
		body     string
		sidecars []string
	}{
		{"Cargo.toml", "[package]\nname = \"tool\"\n", []string{"Cargo.lock", "rust-toolchain.toml", "rust-toolchain", ".cargo/config.toml", ".gitignore"}},
		{"pom.xml", "<project/>", []string{".mvn/maven.config", ".mvn/jvm.config"}},
		{"settings.gradle", "", []string{"gradle.properties"}},
		{"pyproject.toml", "[project]\nname = \"p\"\n", []string{"uv.lock", ".gitignore"}},
	}
	for _, c := range cases {
		files := map[string]string{"svc/x/" + c.manifest: c.body}
		if c.manifest == "Cargo.toml" {
			files["svc/x/src/main.rs"] = "fn main(){}\n" // a library crate is no target
		}
		for _, s := range c.sidecars {
			files["svc/x/"+s] = ""
		}
		root, repo, tree := draftTree(t, files)
		d := Detect(root, repo, tree)
		if len(d.Policy.Targets) != 1 {
			t.Fatalf("%s: %d targets, want 1", c.manifest, len(d.Policy.Targets))
		}
		for _, s := range c.sidecars {
			if !slices.Contains(d.Policy.Targets[0].Inputs, "svc/x/"+s) {
				t.Errorf("no %s target covers svc/x/%s: inputs %v", c.manifest, s, d.Policy.Targets[0].Inputs)
			}
		}
	}
}

var draftedTsc = regexp.MustCompile(`cd '([^']*)' && [a-z -]*tsc -p `)

var draftedInstall = regexp.MustCompile(`^(?:\(cd '([^']*)' && )?(?:corepack )?(pnpm|yarn|npm)(?: (?:--dir|--cwd) '([^']*)')? (?:install|ci)(?: --prefix '([^']*)')?`)

// Every drafted Node target installs in a directory that holds its package
// manager's lockfile, and binds that lockfile, across every workspace shape:
// at the root, nested under a subdirectory (npm, pnpm, Yarn classic and
// Yarn 2+), beside an unrelated root package, standalone, and tsconfig-only
// (Codex, #18100 and #19081: the install directory was wrong for an
// unrelated root package, then for a workspace nested under ui/, then for a
// Yarn workspace under frontend/).
func TestEveryNodeTargetInstallsWhereItsManagersLockfileIs(t *testing.T) {
	locks := map[string]string{pmPnpm: "pnpm-lock.yaml", pmYarn: "yarn.lock", pmNpm: "package-lock.json"}
	layouts := map[string]map[string]string{
		"root pnpm workspace": {
			"pnpm-lock.yaml": "", "pnpm-workspace.yaml": "packages: ['packages/*']\n", "package.json": `{"name":"ws","private":true}`,
			"packages/web/package.json": `{"name":"web","scripts":{"build":"vite build"}}`,
		},
		"nested yarn workspace": {
			"ui/package.json": `{"name":"ui","private":true,"workspaces":["packages/*"]}`, "ui/yarn.lock": "",
			"ui/packages/app/package.json": `{"name":"app","scripts":{"build":"vite build"}}`,
		},
		"nested yarn 2+ workspace": {
			"frontend/package.json": `{"name":"fe","private":true,"workspaces":{"packages":["packages/*"]}}`, "frontend/yarn.lock": "", "frontend/.yarnrc.yml": "",
			"frontend/packages/app/package.json": `{"name":"app","scripts":{"build":"vite build"}}`,
		},
		"nested pnpm workspace": {
			"web/package.json": `{"name":"web","private":true}`, "web/pnpm-workspace.yaml": "packages: ['apps/*']\n", "web/pnpm-lock.yaml": "",
			"web/apps/site/package.json": `{"name":"site","scripts":{"build":"astro build"}}`,
		},
		"nested npm workspace beside an unrelated root package": {
			"package.json": `{"name":"tooling","private":true}`, "package-lock.json": "{}",
			"ui/package.json": `{"name":"ui","private":true,"workspaces":["apps/*"]}`, "ui/package-lock.json": "{}",
			"ui/apps/a/package.json": `{"name":"a","scripts":{"build":"tsc"}}`,
		},
		"turbo workspace": {
			"pnpm-lock.yaml": "", "pnpm-workspace.yaml": "packages: ['apps/*']\n", "package.json": `{"name":"ws","private":true,"scripts":{"build":"turbo run build"}}`, "turbo.json": "{}",
			"apps/web/package.json": `{"name":"web","scripts":{"build":"vite build"}}`,
		},
		"standalone nested project": {
			"web/package.json": `{"name":"web","scripts":{"build":"vite build"}}`, "web/package-lock.json": "{}",
		},
		"tsconfig-only project under a workspace member": {
			"pnpm-lock.yaml": "", "pnpm-workspace.yaml": "packages: ['packages/*']\n", "package.json": `{"name":"ws","private":true}`,
			"packages/app/package.json": `{"name":"app"}`, "packages/app/src/tsconfig.json": "{}",
		},
		"tsconfig-only project in a nested workspace": {
			"ui/package.json": `{"name":"ui","private":true,"workspaces":["libs/*"]}`, "ui/yarn.lock": "",
			"ui/libs/x/tsconfig.json": "{}",
		},
	}
	for label, files := range layouts {
		d := Detect(draftTree(t, files))
		if len(d.Policy.Targets) == 0 {
			t.Errorf("%s: no target", label)
		}
		for _, tg := range d.Policy.Targets {
			if len(tg.Command) != 3 {
				t.Errorf("%s: %s: command %q is not sh -c", label, tg.Name, tg.Command)
				continue
			}
			m := draftedInstall.FindStringSubmatch(tg.Command[2])
			if m == nil {
				t.Errorf("%s: %s: no install leads %q", label, tg.Name, tg.Command[2])
				continue
			}
			dir := "."
			for _, g := range []string{m[1], m[3], m[4]} {
				if g != "" {
					dir = g
				}
			}
			lock := under(dir, locks[m[2]])
			if _, ok := files[lock]; !ok {
				t.Errorf("%s: %s installs with %s in %q, which has no %s: %q", label, tg.Name, m[2], dir, locks[m[2]], tg.Command[2])
			}
			if !slices.Contains(tg.Inputs, lock) {
				t.Errorf("%s: %s does not bind the lockfile it installs from, %s: %v", label, tg.Name, lock, tg.Inputs)
			}
			// The install is frozen with the flag this manager honours: Yarn
			// Classic ignores --immutable (Codex, #19081).
			_, berry := files[under(dir, ".yarnrc.yml")]
			frozen := map[string]string{pmPnpm: "--frozen-lockfile", pmNpm: "npm ci", pmYarn: "--frozen-lockfile"}[m[2]]
			if m[2] == pmYarn && berry {
				frozen = "--immutable"
			}
			if !strings.Contains(tg.Command[2][:min(len(tg.Command[2]), len(m[0])+20)], frozen) {
				t.Errorf("%s: %s installs without %s: %q", label, tg.Name, frozen, tg.Command[2])
			}
			// No drafted command can fetch a tool: every npx runs only what
			// the frozen install put there (Codex, #19081: npx turbo).
			for _, seg := range strings.Split(tg.Command[2], "npx ")[1:] {
				if !strings.HasPrefix(seg, "--no-install ") {
					t.Errorf("%s: %s runs npx without --no-install: %q", label, tg.Name, tg.Command[2])
				}
			}
			// A compiler runs from the package that owns the project, the
			// nearest package.json at or above it (Codex, #19081).
			if c := draftedTsc.FindStringSubmatch(tg.Command[2]); c != nil {
				project := strings.TrimSuffix(tg.Product, "/dist")
				owner := dir
				for a := path.Dir(project); ; a = path.Dir(a) {
					if _, ok := files[under(a, "package.json")]; ok {
						owner = a
						break
					}
					if a == "." {
						break
					}
				}
				if c[1] != owner {
					t.Errorf("%s: %s runs tsc from %q, not %q, the package that owns %s", label, tg.Name, c[1], owner, project)
				}
			}
		}
	}
}

// Every drafted Cargo target's product is a binary its command builds, every
// crate with a binary is built by exactly one target, a workspace root builds
// its members (--workspace), and a library is no target: swept over the
// shapes a Cargo repository takes (Codex, #19081: a library's
// target/release/<package> never exists; a crate the root workspace
// excludes was dropped; a root package's members were never built).
func TestEveryCargoTargetsProductIsABinaryItBuilds(t *testing.T) {
	type want struct {
		bins      []string // a product must be one of these, under the target's dir
		workspace bool     // the command builds the whole workspace
	}
	layouts := map[string]struct {
		files   map[string]string
		targets map[string]want
	}{
		"library crate": {map[string]string{
			"lib/Cargo.toml": "[package]\nname = \"l\"\n", "lib/src/lib.rs": "",
		}, map[string]want{}},
		"binary crate": {map[string]string{
			"tool/Cargo.toml": "[package]\nname = \"wordcount\"\n", "tool/src/main.rs": "",
		}, map[string]want{"tool": {bins: []string{"wordcount"}}}},
		"bin targets only": {map[string]string{
			"cli/Cargo.toml": "[package]\nname = \"c\"\n\n[[bin]]\nname = \"extra\"\npath = \"x.rs\"\n", "cli/x.rs": "", "cli/src/bin/one.rs": "", "cli/src/lib.rs": "",
		}, map[string]want{"cli": {bins: []string{"extra", "one"}}}},
		"root package with workspace members": {map[string]string{
			"Cargo.toml": "[package]\nname = \"app\"\n\n[workspace]\nmembers = [\"crates/*\"]\n", "src/main.rs": "",
			"crates/a/Cargo.toml": "[package]\nname = \"a\"\n", "crates/a/src/main.rs": "",
		}, map[string]want{"mono": {bins: []string{"a", "app"}, workspace: true}}},
		"workspace that excludes a crate": {map[string]string{
			"Cargo.toml":          "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/old\"]\n",
			"crates/a/Cargo.toml": "[package]\nname = \"a\"\n", "crates/a/src/main.rs": "",
			"crates/old/Cargo.toml": "[package]\nname = \"old\"\n", "crates/old/src/main.rs": "",
		}, map[string]want{"mono": {bins: []string{"a"}, workspace: true}, "crates-old": {bins: []string{"old"}}}},
		"autobins off with one explicit binary": {map[string]string{
			"app/Cargo.toml": "[package]\nname = \"app\"\nautobins = false\n\n[[bin]]\nname = \"cli\"\npath = \"src/main.rs\"\n", "app/src/main.rs": "", "app/src/bin/extra.rs": "",
		}, map[string]want{"app": {bins: []string{"cli"}}}},
		"explicit binary claims src/main.rs": {map[string]string{
			"app/Cargo.toml": "[package]\nname = \"app\"\n\n[[bin]]\nname = \"cli\"\npath = \"src/main.rs\"\n", "app/src/main.rs": "",
		}, map[string]want{"app": {bins: []string{"cli"}}}},
		"root package beside an independent crate": {map[string]string{
			"Cargo.toml": "[package]\nname = \"app\"\n", "src/main.rs": "",
			"tool/Cargo.toml": "[package]\nname = \"w\"\n", "tool/src/main.rs": "",
		}, map[string]want{"mono": {bins: []string{"app"}}, "tool": {bins: []string{"w"}}}},
	}
	for label, l := range layouts {
		d := Detect(draftTree(t, l.files))
		got := map[string]Target{}
		for _, tg := range d.Policy.Targets {
			got[tg.Name] = tg
		}
		for name := range got {
			if _, ok := l.targets[name]; !ok {
				t.Errorf("%s: unexpected target %s: %+v", label, name, got[name])
			}
		}
		for name, w := range l.targets {
			tg, ok := got[name]
			if !ok {
				t.Errorf("%s: no target %s builds %v", label, name, w.bins)
				continue
			}
			dir := strings.ReplaceAll(name, "-", "/")
			if name == "mono" {
				dir = "."
			}
			okProduct := false
			for _, b := range w.bins {
				okProduct = okProduct || tg.Product == under(dir, "target/release/"+b)
			}
			if !okProduct {
				t.Errorf("%s: %s product %q is none of the binaries it builds, %v", label, name, tg.Product, w.bins)
			}
			// cargo runs in the crate's own directory: rustup and cargo find
			// rust-toolchain.toml and .cargo/config.toml from there, never
			// from --manifest-path (Codex, #19081).
			if script := tg.Command[len(tg.Command)-1]; strings.Contains(script, "--manifest-path") || (dir != "." && !strings.HasPrefix(script, "cd "+shq(dir)+" && ")) {
				t.Errorf("%s: %s does not run cargo in %s: %q", label, name, dir, script)
			}
			// Every cargo invocation resolves only from the committed
			// Cargo.lock (Codex, #19081).
			for _, seg := range strings.Split(tg.Command[len(tg.Command)-1], "cargo ")[1:] {
				if !strings.Contains(strings.SplitN(seg, "&&", 2)[0], "--locked") {
					t.Errorf("%s: %s runs cargo without --locked: %q", label, name, tg.Command)
				}
			}
			if cmd := strings.Join(tg.Command, " "); strings.Contains(cmd, "--workspace") != w.workspace {
				t.Errorf("%s: %s: --workspace in %q, want %v", label, name, cmd, w.workspace)
			}
			asked := slices.ContainsFunc(d.Questions, func(q Question) bool { return q.Target == name && strings.Contains(q.Ask, "several binaries") })
			if asked != (len(w.bins) > 1) {
				t.Errorf("%s: %s builds %v: asked which ships = %v", label, name, w.bins, asked)
			}
		}
	}
}

// A workspace root with a build script is either a target or a question:
// its own application is never silently left without a product check
// (Codex, #19081).
func TestAWorkspaceRootBuildIsNeverSilentlyDropped(t *testing.T) {
	d := Detect(draftTree(t, map[string]string{
		"pnpm-lock.yaml": "", "pnpm-workspace.yaml": "packages: ['libs/*']\n",
		"package.json":         `{"name":"app","private":true,"scripts":{"build":"vite build"}}`,
		"libs/ui/package.json": `{"name":"ui","scripts":{"build":"tsc"}}`,
	}))
	for _, tg := range d.Policy.Targets {
		if tg.Name == "mono" {
			return
		}
	}
	if !slices.ContainsFunc(d.Questions, func(q Question) bool {
		return q.Target == "mono" && strings.Contains(q.Ask, "workspace root")
	}) {
		t.Fatalf("the workspace root's build is neither a target nor a question: %+v", d.Questions)
	}
}
