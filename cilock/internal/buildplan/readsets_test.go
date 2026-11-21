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
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes files under a temp root and returns it with the tree.
func writeTree(t *testing.T, files map[string]string) (string, []TreeFile) {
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
	return root, tree
}

// Each case is one toolchain read set, taken from a traced run in the trace
// simulation corpus (tmp/sim, rounds 2 and 3): the platform's
// inputs-too-narrow verdict named `reads` as tracked files the build opened
// outside the target's globs. The draft for the same repository shape must
// cover every one of them, so its first traced run is not refused. Wider is
// safe (a needless rerun); narrower is a refusal.
func TestDraftCoversTracedReads(t *testing.T) {
	cases := []struct {
		name, target string
		files        map[string]string
		reads        []string
	}{
		{
			// rust-single, rust-buildrs-codegen: cargo reads .gitignore when it packages the crate's file list.
			name: "cargo reads .gitignore", target: "rs",
			files: map[string]string{
				"Cargo.toml": "[package]\nname = \"wordcount\"\n", "Cargo.lock": "", ".gitignore": "target/\n",
				"src/main.rs": "fn main(){}\n",
			},
			reads: []string{".gitignore", "Cargo.toml", "src/main.rs"},
		},
		{
			// rust-single: build.rs declares and reads VERSION.
			name: "build.rs rerun-if-changed file", target: "rs",
			files: map[string]string{
				"Cargo.toml": "[package]\nname = \"wordcount\"\n", "VERSION": "1.0.0\n", "src/main.rs": "fn main(){}\n",
				"build.rs": "fn main() {\n    println!(\"cargo:rerun-if-changed=VERSION\");\n    let v = std::fs::read_to_string(\"VERSION\").unwrap();\n}\n",
			},
			reads: []string{"VERSION"},
		},
		{
			// rust-buildrs-codegen: build.rs generates code from schema/messages.txt.
			name: "build.rs codegen input", target: "rs",
			files: map[string]string{
				"Cargo.toml": "[package]\nname = \"msgs\"\n", "schema/messages.txt": "hi\n", "src/main.rs": "fn main(){}\n",
				"build.rs": "fn main() {\n    println!(\"cargo::rerun-if-changed=schema/messages.txt\");\n    let src = fs::read_to_string(\"schema/messages.txt\").unwrap();\n}\n",
			},
			reads: []string{"schema/messages.txt"},
		},
		{
			// A rerun-if-changed directory: cargo watches everything under it.
			name: "build.rs rerun-if-changed directory", target: "rs",
			files: map[string]string{
				"Cargo.toml": "[package]\nname = \"p\"\n", "proto/a.proto": "", "proto/sub/b.proto": "", "src/main.rs": "fn main(){}\n",
				"build.rs": "fn main() { println!(\"cargo:rerun-if-changed=proto\"); compile(\"proto\"); }\n",
			},
			reads: []string{"proto/a.proto", "proto/sub/b.proto"},
		},
		{
			// A build.rs that declares nothing: cargo reruns it on any change in
			// the package, and it may read any of it. Fail closed to the package.
			name: "build.rs with no rerun-if-changed", target: "rs",
			files: map[string]string{
				"Cargo.toml": "[package]\nname = \"p\"\n", "data/x.txt": "", "src/main.rs": "fn main(){}\n",
				"build.rs": "fn main() { let d = format!(\"{}/x.txt\", \"data\"); std::fs::read(d).unwrap(); }\n",
			},
			reads: []string{"data/x.txt"},
		},
		{
			// A nested crate whose build.rs reads a file of the repository root
			// (cargo runs build.rs in the package directory).
			name: "nested build.rs reads ../", target: "tool",
			files: map[string]string{
				"tool/Cargo.toml": "[package]\nname = \"tool\"\n", "VERSION": "1\n", "tool/src/main.rs": "fn main(){}\n",
				"tool/build.rs": "fn main() { println!(\"cargo:rerun-if-changed=../VERSION\"); }\n",
			},
			reads: []string{"VERSION"},
		},
		{
			// rust-workspace: a workspace build reads every member's Cargo.toml.
			name: "cargo workspace members", target: "rs",
			files: map[string]string{
				"Cargo.toml": "[workspace]\nmembers = [\"crates/cli\", \"crates/server\"]\n", "Cargo.lock": "",
				"crates/cli/Cargo.toml": "[package]\nname = \"cli\"\n", "crates/cli/src/main.rs": "fn main(){}\n",
				"crates/server/Cargo.toml": "[package]\nname = \"server\"\n", "crates/server/src/main.rs": "fn main(){}\n",
			},
			reads: []string{"crates/cli/Cargo.toml", "crates/server/Cargo.toml", "Cargo.lock"},
		},
		{
			// ts-shared-config: a package's tsconfig includes ../../shared and extends the root base.
			name: "tsconfig include outside the package", target: "packages-app",
			files: map[string]string{
				"package.json": `{"name":"ws","private":true,"workspaces":["packages/*"]}`, "package-lock.json": "{}",
				"tsconfig.base.json":           `{"compilerOptions":{"strict":true}}`,
				"shared/types.ts":              "export type T = 1;\n",
				"packages/app/tsconfig.json":   "{\n  // comment\n  \"extends\": \"../../tsconfig.base.json\",\n  \"compilerOptions\": {\"outDir\": \"dist\", \"rootDir\": \"../..\"},\n  \"include\": [\"src\", \"../../shared\",],\n}\n",
				"packages/app/src/main.ts":     "export {};\n",
				"packages/admin/tsconfig.json": `{"include":["src"]}`,
			},
			reads: []string{"shared/types.ts", "tsconfig.base.json", "package-lock.json", "package.json"},
		},
		{
			// tsc follows extends and project references wherever they point.
			name: "tsconfig extends and references", target: "app",
			files: map[string]string{
				"configs/tsconfig.base.json": `{"compilerOptions":{"strict":true}}`,
				"lib/tsconfig.json":          `{"extends":"../configs/tsconfig.base","files":["index.ts"]}`,
				"lib/index.ts":               "export {};\n",
				"app/tsconfig.json":          `{"extends":"../configs/tsconfig.base.json","references":[{"path":"../lib"}],"include":["src/**/*.ts"]}`,
				"app/src/main.ts":            "export {};\n",
			},
			reads: []string{"configs/tsconfig.base.json", "lib/tsconfig.json", "lib/index.ts"},
		},
		{
			// gen-committed: the generator (go run ../../tools/gen) opens
			// ../../data/colors.txt from the directive's package. Its output is
			// not committed here, so the command generates and the data file is an input.
			name: "go generate reads a data file", target: "gen",
			files: map[string]string{
				"go.mod": "module example.com/gen\n", "cmd/palette/main.go": "package main\nfunc main(){}\n",
				"internal/colors/doc.go": "package colors\n\n//go:generate go run ../../tools/gen\n",
				"tools/gen/main.go":      "package main\nimport \"os\"\nfunc main(){ os.Open(\"../../data/colors.txt\") }\n",
				"data/colors.txt":        "red\n",
			},
			reads: []string{"data/colors.txt", "tools/gen/main.go"},
		},
		{
			// A directive that names its input file (protoc api.proto).
			name: "go generate argument file", target: "pb",
			files: map[string]string{
				"go.mod": "module example.com/pb\n", "main.go": "package main\nfunc main(){}\n",
				"api/doc.go": "package api\n//go:generate protoc --go_out=. ../proto/api.proto\n", "proto/api.proto": "",
			},
			reads: []string{"proto/api.proto"},
		},
		{
			// pnpm-monorepo: an install reads every workspace package.json, the
			// lockfile and pnpm-workspace.yaml; pkg... builds core first.
			name: "pnpm workspace install", target: "packages-cli",
			files: map[string]string{
				"package.json": `{"name":"demo","private":true}`, "pnpm-lock.yaml": "", "pnpm-workspace.yaml": "packages: ['packages/*']\n",
				"packages/core/package.json": `{"name":"@demo/core","scripts":{"build":"node build.mjs"}}`,
				"packages/core/build.mjs":    "", "packages/core/src/index.js": "",
				"packages/ui/package.json":  `{"name":"@demo/ui","scripts":{"build":"node build.mjs"},"dependencies":{"@demo/core":"workspace:*"}}`,
				"packages/cli/package.json": `{"name":"@demo/cli","scripts":{"build":"node build.mjs"},"dependencies":{"@demo/core":"workspace:*"}}`,
				"packages/cli/build.mjs":    "",
			},
			reads: []string{"package.json", "packages/core/build.mjs", "packages/core/package.json", "packages/core/src/index.js",
				"packages/ui/package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"},
		},
		{
			// yarn-berry: foreach -Rt builds the shared workspace first.
			name: "yarn berry workspace dependency", target: "packages-web",
			files: map[string]string{
				"package.json": `{"name":"yb","private":true,"workspaces":["packages/*"]}`, "yarn.lock": "", ".yarnrc.yml": "nodeLinker: node-modules\n",
				"packages/shared/package.json": `{"name":"@yb/shared","scripts":{"build":"node build.mjs"}}`,
				"packages/shared/build.mjs":    "", "packages/shared/src/index.js": "",
				"packages/web/package.json": `{"name":"@yb/web","scripts":{"build":"node build.mjs"},"dependencies":{"@yb/shared":"workspace:*"}}`,
			},
			reads: []string{"packages/shared/build.mjs", "packages/shared/src/index.js", "packages/web/package.json", ".yarnrc.yml"},
		},
		{
			// vite-app: vite reads index.html and its config beside the package.
			name: "vite package files", target: "web",
			files: map[string]string{
				"web/package.json": `{"name":"web","scripts":{"build":"vite build"}}`, "web/package-lock.json": "{}",
				"web/index.html": "", "web/vite.config.js": "", "web/src/main.js": "", "web/src/style.css": "",
			},
			reads: []string{"web/index.html", "web/vite.config.js", "web/src/style.css", "web/package.json"},
		},
		{
			// go-workspace: in go.work mode go reads go.work and every module's go.mod.
			name: "go.work mode", target: "app",
			files: map[string]string{
				"go.work":    "go 1.22\n\nuse (\n\t./app\n\t./lib\n\t./tool\n)\n",
				"app/go.mod": "module example.com/app\n", "app/main.go": "package main\nfunc main(){}\n",
				"lib/go.mod": "module example.com/lib\n", "lib/lib.go": "package lib\n",
				"tool/go.mod": "module example.com/tool\n", "tool/main.go": "package main\nfunc main(){}\n",
			},
			reads: []string{"go.work", "lib/go.mod", "lib/lib.go", "tool/go.mod"},
		},
		{
			// go-multimod: a local replace reads the replaced module.
			name: "go local replace", target: "services-api",
			files: map[string]string{
				"services/api/go.mod":  "module example.com/api\nrequire example.com/shared v0.0.0\nreplace example.com/shared => ../../libs/shared\n",
				"services/api/main.go": "package main\nfunc main(){}\n",
				"libs/shared/go.mod":   "module example.com/shared\n", "libs/shared/shared.go": "package shared\n",
			},
			reads: []string{"libs/shared/go.mod", "libs/shared/shared.go"},
		},
		{
			// go-vendor: -mod=vendor reads vendor/modules.txt and the vendored sources.
			name: "go vendor", target: "upper",
			files: map[string]string{
				"upper/go.mod": "module example.com/upper\n", "upper/main.go": "package main\nfunc main(){}\n",
				"upper/vendor/modules.txt": "", "upper/vendor/example.com/strutil/strutil.go": "package strutil\n",
			},
			reads: []string{"upper/go.mod", "upper/vendor/modules.txt", "upper/vendor/example.com/strutil/strutil.go"},
		},
		{
			// cgo-clib, product-chain: cgo compiles the module's C sources and headers.
			name: "cgo C sources", target: "cg",
			files: map[string]string{
				"go.mod": "module example.com/cg\n", "main.go": "package main\nimport \"C\"\nfunc main(){}\n",
				"csrc/cmath.c": "", "include/cmath.h": "", "internal/cmath/cmath_impl.c": "",
			},
			reads: []string{"csrc/cmath.c", "include/cmath.h", "internal/cmath/cmath_impl.c"},
		},
		{
			// java-maven-multi: the reactor reads the aggregator and every sibling pom.
			name: "maven reactor", target: "mvn",
			files: map[string]string{
				"pom.xml":        "<project><modules><module>common</module><module>service</module><module>tool</module></modules></project>",
				"common/pom.xml": "<project/>", "service/pom.xml": "<project/>", "tool/pom.xml": "<project/>",
				"service/src/main/java/A.java": "",
			},
			reads: []string{"pom.xml", "common/pom.xml", "tool/pom.xml", "service/src/main/java/A.java"},
		},
		{
			// cpp-cmake: configure reads every CMakeLists.txt the project adds.
			name: "cmake configure", target: "cm",
			files: map[string]string{
				"CMakeLists.txt":     "add_subdirectory(app)\nadd_subdirectory(lib)\nadd_subdirectory(tools)\n",
				"app/CMakeLists.txt": "", "app/main.cpp": "", "lib/CMakeLists.txt": "", "lib/include/shapes.hpp": "",
				"lib/shapes.cpp": "", "tools/CMakeLists.txt": "", "tools/perim.cpp": "",
			},
			reads: []string{"CMakeLists.txt", "app/CMakeLists.txt", "lib/CMakeLists.txt", "tools/CMakeLists.txt", "lib/include/shapes.hpp", "tools/perim.cpp"},
		},
		{
			// python-uv: the build backend (hatchling) reads .gitignore and pyproject.toml.
			name: "python build backend", target: "geo",
			files: map[string]string{
				"pyproject.toml": "[project]\nname = \"geo-utils\"\n", "uv.lock": "", ".gitignore": "dist/\n",
				"src/geo/__init__.py": "",
			},
			reads: []string{".gitignore", "pyproject.toml", "uv.lock", "src/geo/__init__.py"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root, tree := writeTree(t, c.files)
			var got *Target
			d := Detect(root, c.target, tree)
			for i := range d.Policy.Targets {
				if d.Policy.Targets[i].Name == c.target {
					got = &d.Policy.Targets[i]
				}
			}
			if got == nil {
				t.Fatalf("no target %q drafted; got %+v", c.target, d.Policy.Targets)
			}
			for _, r := range c.reads {
				if !got.Covers(r) {
					t.Errorf("draft %s does not cover %s, which the traced build read; inputs %v", c.target, r, got.Inputs)
				}
			}
		})
	}
}

// The rules widen, never to everything: a build.rs that declares its reads
// keeps the target off the crate's unrelated files, and a tsconfig include
// adds only what it names.
func TestDraftReadSetsStayScoped(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"wordcount\"\n", "VERSION": "1\n", "README.md": "", "docs/guide.md": "",
		"src/main.rs": "fn main(){}\n",
		"build.rs":    "fn main() { println!(\"cargo:rerun-if-changed=VERSION\"); }\n",
	})
	tg := Detect(root, "rs", tree).Policy.Targets[0]
	for _, p := range []string{"README.md", "docs/guide.md"} {
		if tg.Covers(p) {
			t.Errorf("a build.rs that declares VERSION widened the target to %s: %v", p, tg.Inputs)
		}
	}
	root, tree = writeTree(t, map[string]string{
		"app/package.json":  `{"name":"app","scripts":{"build":"tsc"}}`,
		"app/tsconfig.json": `{"include":["src","../shared"]}`,
		"shared/types.ts":   "", "other/x.ts": "",
	})
	for _, tg := range Detect(root, "ws", tree).Policy.Targets {
		if tg.Name == "app" && tg.Covers("other/x.ts") {
			t.Errorf("a tsconfig include of ../shared widened app to other/: %v", tg.Inputs)
		}
		for _, in := range tg.Inputs {
			if filepath.IsAbs(in) || len(in) > 1 && in[:2] == ".." {
				t.Errorf("an input escapes the repository: %q", in)
			}
		}
	}
}

// A build.rs that declares no rerun-if-changed widens to its package and
// still names its other reads: tool/build.rs reading "../VERSION" makes the
// root VERSION an input.
func TestDraftUndeclaredBuildScriptKeepsNamedPaths(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"tool/Cargo.toml": "[package]\nname = \"tool\"\n", "VERSION": "1\n", "tool/src/main.rs": "fn main(){}\n",
		"tool/build.rs": "fn main() { let v = std::fs::read_to_string(\"../VERSION\").unwrap(); }\n",
	})
	tg := Detect(root, "tool", tree).Policy.Targets[0]
	for _, p := range []string{"VERSION", "tool/build.rs", "tool/src/main.rs"} {
		if !tg.Covers(p) {
			t.Errorf("draft does not cover %s; inputs %v", p, tg.Inputs)
		}
	}
}

// A project reference to a config not named tsconfig.json still builds that
// project's default source set when the config names no files or include.
func TestDraftReferencedNamedConfigCoversItsSources(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"app/package.json":        `{"name":"app","scripts":{"build":"tsc -b"}}`,
		"app/tsconfig.json":       `{"references":[{"path":"../lib/tsconfig.build.json"}],"include":["src"]}`,
		"app/src/main.ts":         "",
		"lib/tsconfig.build.json": `{"compilerOptions":{"composite":true}}`,
		"lib/src/index.ts":        "",
	})
	for _, tg := range Detect(root, "ws", tree).Policy.Targets {
		if tg.Name != "app" {
			continue
		}
		for _, p := range []string{"lib/tsconfig.build.json", "lib/src/index.ts"} {
			if !tg.Covers(p) {
				t.Errorf("app does not cover %s, which tsc -b reads through the reference; inputs %v", p, tg.Inputs)
			}
		}
		return
	}
	t.Fatal("no app target drafted")
}

// A nested module's generator is that module's business: the root module's
// command never names its package (Codex, #18140 r1).
func TestDraftGenerateStopsAtNestedModule(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"go.mod": "module example.com/root\n", "main.go": "package main\nfunc main(){}\n",
		"examples/demo/go.mod":  "module example.com/demo\n",
		"examples/demo/main.go": "package main\n\n//go:generate stringer -type=Mode\nfunc main(){}\n",
	})
	for _, tg := range Detect(root, "root", tree).Policy.Targets {
		if cmd := strings.Join(tg.Command, " "); strings.Contains(cmd, "go -C '.' generate") {
			t.Errorf("%s: the root module runs a nested module's generator: %q", tg.Name, cmd)
		}
	}
}

// Each directive that names nothing tracked widens to its package, even when
// a sibling directive names a tracked file (Codex, #18140 r1).
func TestDraftGenerateFallbackIsPerDirective(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"go.mod": "module example.com/gen\n", "main.go": "package main\nfunc main(){}\n",
		"db/doc.go":    "package db\n\n//go:generate protoc --go_out=. api.proto\n//go:generate sqlc generate\n",
		"db/api.proto": "", "db/sqlc.yaml": "version: 2\n",
	})
	tg := Detect(root, "gen", tree).Policy.Targets[0]
	if !tg.Covers("db/sqlc.yaml") {
		t.Errorf("sqlc names nothing tracked, so its package is its input; inputs %v", tg.Inputs)
	}
}

// A declared rerun-if-changed path init cannot resolve widens to the
// package (Codex, #18140 r1).
func TestDraftUnresolvedRerunWidensToPackage(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"x\"\nversion = \"0.1.0\"\n", "Cargo.lock": "",
		"src/main.rs": "fn main(){}\n",
		"build.rs":    "fn main(){ let p = \"cfg\"; println!(\"cargo:rerun-if-changed={p}\"); }\n",
		"data/x.txt":  "",
	})
	var got []string
	for _, tg := range Detect(root, "x", tree).Policy.Targets {
		got = append(got, tg.Inputs...)
		if !tg.Covers("data/x.txt") {
			t.Errorf("%s: an unresolved rerun-if-changed must widen to the package; inputs %v", tg.Name, tg.Inputs)
		}
	}
	if len(got) == 0 {
		t.Fatal("no cargo target drafted")
	}
}

// go run gen.go: the literals of the generator file name its reads
// (Codex, #18140 r2).
func TestDraftGoRunFileCoversItsLiterals(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"go.mod": "module example.com/gen\n", "main.go": "package main\nfunc main(){}\n",
		"internal/colors/doc.go": "package colors\n\n//go:generate go run gen.go\n",
		"internal/colors/gen.go": "//go:build ignore\n\npackage main\nfunc main(){ os.ReadFile(\"../../data/colors.txt\") }\n",
		"data/colors.txt":        "red\n",
	})
	if tg := Detect(root, "gen", tree).Policy.Targets[0]; !tg.Covers("data/colors.txt") {
		t.Errorf("gen.go reads data/colors.txt; inputs %v", tg.Inputs)
	}
}

// Every directive runs and every directive's reads are inputs: two stringer
// directives with one committed output, a bpf2go wrapper committed without
// its .o, and a generator package's data file (Codex, #18140 r1-r4).
func TestDraftGeneratesEveryDirective(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"go.mod": "module example.com/gen\n", "main.go": "package main\nfunc main(){}\n",
		"shapes/doc.go":          "package shapes\n\n//go:generate stringer -type=Color\n//go:generate stringer -type=Shape\n",
		"shapes/color_string.go": "// Code generated by \"stringer -type=Color\"; DO NOT EDIT.\n\npackage shapes\n",
		"bpf/gen.go":             "package bpf\n\n//go:generate go run github.com/cilium/ebpf/cmd/bpf2go probe probe.c\n",
		"bpf/probe_bpfel.go":     "// Code generated by bpf2go; DO NOT EDIT.\n\npackage bpf\n",
		"bpf/probe.c":            "int x;\n",
		"colors/doc.go":          "package colors\n\n//go:generate go run ../tools/gen\n",
		"tools/gen/main.go":      "package main\nfunc main(){ os.ReadFile(\"../data/colors.txt\") }\n",
		"data/colors.txt":        "red\n",
	})
	tg := Detect(root, "gen", tree).Policy.Targets[0]
	if cmd := strings.Join(tg.Command, " "); !strings.Contains(cmd, "go -C '.' generate ./... && ") || strings.Contains(cmd, "-run") {
		t.Errorf("the command must run every directive, selecting none: %q", cmd)
	}
	for _, in := range []string{"shapes/doc.go", "bpf/probe.c", "data/colors.txt"} {
		if !tg.Covers(in) {
			t.Errorf("a generator that runs reads %s; inputs %v", in, tg.Inputs)
		}
	}
}

// Editing a directive cannot leave the drafted command selecting nothing:
// the command does not name directives (Codex, #18140 r4).
func TestDraftCommandDoesNotNameDirectives(t *testing.T) {
	cmd := func(directive string) string {
		root, tree := writeTree(t, map[string]string{
			"go.mod": "module example.com/gen\n", "main.go": "package main\nfunc main(){}\n",
			"state/doc.go": "package state\n\n" + directive + "\n",
		})
		return strings.Join(Detect(root, "gen", tree).Policy.Targets[0].Command, " ")
	}
	if a, b := cmd("//go:generate stringer -type=State"), cmd("//go:generate stringer -type=State -linecomment"); a != b {
		t.Errorf("an edited directive changes the command: %q vs %q", a, b)
	}
}

func tsTarget(t *testing.T, files map[string]string, name string) Target {
	t.Helper()
	root, tree := writeTree(t, files)
	var names []string
	for _, tg := range Detect(root, "repo", tree).Policy.Targets {
		if tg.Name == name {
			return tg
		}
		names = append(names, tg.Name)
	}
	t.Fatalf("no target %s among %v", name, names)
	return Target{}
}

// A child's include replaces its base's; a base's references are not
// inherited; a referenced project's own extends and references are followed
// (Codex, #18140 r3-r4).
func TestDraftTsconfigInheritance(t *testing.T) {
	files := map[string]string{
		"tsconfig.base.json":       `{"include":["**/*"],"references":[{"path":"./other"}]}`,
		"other/tsconfig.json":      `{}`,
		"other/x.ts":               "",
		"stray/y.ts":               "",
		"app/package.json":         `{"name":"app","scripts":{"build":"tsc -b"}}`,
		"app/package-lock.json":    "{}",
		"app/tsconfig.json":        `{"extends":"../tsconfig.base.json","include":["src"],"references":[{"path":"../lib"}]}`,
		"app/src/a.ts":             "",
		"lib/tsconfig.json":        `{"extends":"../shared/tsconfig.lib.json","references":[{"path":"../core"}]}`,
		"lib/l.ts":                 "",
		"shared/tsconfig.lib.json": `{}`,
		"core/tsconfig.json":       `{}`,
		"core/c.ts":                "",
	}
	tg := tsTarget(t, files, "app")
	for _, in := range []string{"tsconfig.base.json", "lib/l.ts", "shared/tsconfig.lib.json", "core/c.ts"} {
		if !tg.Covers(in) {
			t.Errorf("app's build reads %s; inputs %v", in, tg.Inputs)
		}
	}
	for _, out := range []string{"other/x.ts", "stray/y.ts"} {
		if tg.Covers(out) {
			t.Errorf("app's build does not read %s (base include overridden, base references not inherited); inputs %v", out, tg.Inputs)
		}
	}
}

// extends [baseA, baseB]: baseB's include wins, so what only baseB includes
// is an input (Codex, #18140 r5).
func TestDraftTsconfigLaterBaseWins(t *testing.T) {
	tg := tsTarget(t, map[string]string{
		"base/a.json":           `{"include":["src"]}`,
		"base/b.json":           `{"include":["../shared"]}`,
		"shared/types.ts":       "",
		"app/package.json":      `{"name":"app","scripts":{"build":"tsc -b"}}`,
		"app/package-lock.json": "{}",
		"app/tsconfig.json":     `{"extends":["../base/a.json","../base/b.json"]}`,
		"app/a.ts":              "",
	}, "app")
	if !tg.Covers("shared/types.ts") {
		t.Errorf("baseB's include is in effect; inputs %v", tg.Inputs)
	}
}

// go run . in a generator package: its own literals are its reads
// (Codex, #18140 r5).
func TestDraftGoRunDotCoversItsLiterals(t *testing.T) {
	root, tree := writeTree(t, map[string]string{
		"go.mod": "module example.com/gen\n", "main.go": "package main\nfunc main(){}\n",
		"tools/gen/main.go": "package main\n\n//go:generate go run .\nfunc main(){ os.ReadFile(\"../../data/colors.txt\") }\n",
		"data/colors.txt":   "red\n",
	})
	if tg := Detect(root, "gen", tree).Policy.Targets[0]; !tg.Covers("data/colors.txt") {
		t.Errorf("go run . reads data/colors.txt; inputs %v", tg.Inputs)
	}
}
