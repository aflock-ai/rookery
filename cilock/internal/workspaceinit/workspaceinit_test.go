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

package workspaceinit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

// regenEnv rewrites the golden files: CILOCK_WORKSPACE_INIT_REGEN=1 go test ./internal/workspaceinit
const regenEnv = "CILOCK_WORKSPACE_INIT_REGEN"

func attrs(p Plan) []string {
	out := make([]string, 0, len(p.Packages))
	for _, pkg := range p.Packages {
		out = append(out, pkg.Attr)
	}
	return out
}

func report(p Plan) string {
	var b strings.Builder
	for _, f := range p.Findings {
		b.WriteString(f.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// TestFixtureRepos runs Detect and Render over small repositories in
// testdata/repos and holds both the report and the flake to a golden file.
func TestFixtureRepos(t *testing.T) {
	cases := []struct {
		repo   string
		mapped bool
		// must appear in the rendered flake, so a golden regen cannot quietly lose them
		contains []string
		absent   []string
	}{
		{"go", true, []string{"pkgs.go_1_26", `test = [ "go" "test" "./..." ];`}, []string{"golangci"}},
		{"node", true, []string{"pkgs.nodejs_22", `test = [ "npm" "test" ];`, `lint = [ "npm" "run" "lint" ];`}, []string{"pnpm"}},
		{"node-engines", true, []string{"pkgs.nodejs_24", `test = [ "npm" "test" ];`}, nil},
		{"python", true, []string{"pkgs.python312", `test = [ "python" "-m" "pytest" ];`}, nil},
		{"rust", true, []string{"pkgs.rustc", "pkgs.cargo", `test = [ "cargo" "test" ];`}, nil},
		{"legacy-rust", true, []string{"pkgs.rustc", "pkgs.cargo"}, nil},
		{"mixed", true, []string{"pkgs.go_1_27", "pkgs.nodejs_22", "pkgs.python313", "pkgs.rustc", `test-go = [ "go" "test" "./..." ];`, `test-node = [ "npm" "test" ];`}, nil},
		{"nothing", false, []string{"cilock.steps = { };"}, []string{"pkgs.go_", "pkgs.nodejs"}},
		{"unmappable", false, nil, []string{"pkgs.go_", "pkgs.nodejs", "pkgs.python3", "pkgs.rustc"}},
	}
	for _, tc := range cases {
		t.Run(tc.repo, func(t *testing.T) {
			p := Detect(os.DirFS(filepath.Join("testdata", "repos", tc.repo)))
			require.Equal(t, tc.mapped, p.HasToolchain())
			flake := string(Render(p))
			for _, s := range tc.contains {
				require.Contains(t, flake, s)
			}
			for _, s := range tc.absent {
				require.NotContains(t, flake, s)
			}
			require.Contains(t, flake, `github:NixOS/nixpkgs/`+NixpkgsRev)
			require.Contains(t, flake, "pkgs.git")

			golden(t, filepath.Join("testdata", "golden", tc.repo+".flake.nix"), flake)
			golden(t, filepath.Join("testdata", "golden", tc.repo+".report.txt"), report(p))
		})
	}
}

func golden(t *testing.T, path, got string) {
	t.Helper()
	if os.Getenv(regenEnv) == "1" {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(got), 0o644)) //nolint:gosec // G306: committed test golden
		return
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err, "missing golden; regenerate with %s=1", regenEnv)
	require.Equal(t, string(want), got, "golden %s is stale; regenerate with %s=1", path, regenEnv)
}

// TestUnmappableIsReportedNeverGuessed: every pin the table cannot carry is a
// finding that says so, and nothing about it reaches the flake.
func TestUnmappableIsReportedNeverGuessed(t *testing.T) {
	p := Detect(os.DirFS(filepath.Join("testdata", "repos", "unmappable")))
	got := report(p)
	for _, want := range []string{
		"could not map go 1.25.0 (go.mod go)",
		"could not map node lts/* (.nvmrc)",
		"could not map python pypy3.10 (.python-version)",
		"could not map rust nightly-2024-05-01 (rust-toolchain.toml)",
	} {
		require.Contains(t, got, want)
	}
	require.Equal(t, []string{"git"}, attrs(p), "only git: nothing unmappable reaches the flake")
	require.Empty(t, p.Steps)
}

func TestDeterministic(t *testing.T) {
	fsys := os.DirFS(filepath.Join("testdata", "repos", "mixed"))
	first := Render(Detect(fsys))
	for range 20 {
		require.Equal(t, string(first), string(Render(Detect(fsys))))
	}
}

// TestMapFSTable covers the version forms the fixtures do not: each row is a
// whole repository in memory.
func TestMapFSTable(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string // lines of the report
	}{
		{"go.mod only go line", map[string]string{"go.mod": "module m\ngo 1.26.4\n"},
			[]string{"go 1.26.4 (go.mod go) -> go_1_26"}},
		{"go toolchain line wins over go line", map[string]string{"go.mod": "module m\ngo 1.26.0\ntoolchain go1.27.1\n"},
			[]string{"go 1.27.1 (go.mod toolchain) -> go_1_27"}},
		{"go toolchain default falls back to go line", map[string]string{"go.mod": "module m\ngo 1.26.2\ntoolchain default\n"},
			[]string{"go 1.26.2 (go.mod go) -> go_1_26"}},
		{"go patch newer than the pinned nixpkgs carries", map[string]string{"go.mod": "module m\ngo 1.26.99\n"},
			[]string{"could not map go 1.26.99 (go.mod go)"}},
		{"go release candidate", map[string]string{"go.mod": "module m\ngo 1.27rc1\n"},
			[]string{"could not map go 1.27rc1 (go.mod go)"}},
		{"go comment and tabs", map[string]string{"go.mod": "module m\n\ngo\t1.26 // min\n"},
			[]string{"go 1.26 (go.mod go) -> go_1_26"}},
		{"nvmrc with v prefix", map[string]string{".nvmrc": "v24.22.2\n"},
			[]string{"node v24.22.2 (.nvmrc) -> nodejs_24"}},
		{"nvmrc exact patch the table does not carry", map[string]string{".nvmrc": "22.23.1\n"},
			[]string{"could not map node 22.23.1 (.nvmrc): the pinned nixpkgs carries 22.23.5"}},
		{"nvmrc minor prefix", map[string]string{".nvmrc": "22.23"},
			[]string{"node 22.23 (.nvmrc) -> nodejs_22"}},
		{"nvmrc minor prefix it does not carry", map[string]string{".nvmrc": "22.5"},
			[]string{"could not map node 22.5 (.nvmrc)"}},
		{"nvmrc major only", map[string]string{".nvmrc": "26"},
			[]string{"node 26 (.nvmrc) -> nodejs_26"}},
		{"nvmrc end of life major", map[string]string{".nvmrc": "20"},
			[]string{"could not map node 20 (.nvmrc)"}},
		{"nvmrc wildcard minor", map[string]string{".nvmrc": "22.x"},
			[]string{"node 22.x (.nvmrc) -> nodejs_22"}},
		{"engines caret", map[string]string{"package.json": `{"engines":{"node":"^22.1.0"}}`},
			[]string{"node ^22.1.0 (package.json engines.node) -> nodejs_22"}},
		{"engines tilde inside the carried minor", map[string]string{"package.json": `{"engines":{"node":"~22.23.0"}}`},
			[]string{"node ~22.23.0 (package.json engines.node) -> nodejs_22"}},
		{"engines tilde whose upper bound excludes the carried version", map[string]string{"package.json": `{"engines":{"node":"~22.5.0"}}`},
			[]string{"could not map node ~22.5.0 (package.json engines.node)"}},
		{"engines caret above the carried version", map[string]string{"package.json": `{"engines":{"node":"^22.30.0"}}`},
			[]string{"could not map node ^22.30.0 (package.json engines.node)"}},
		{"engines exact", map[string]string{"package.json": `{"engines":{"node":"22.23.5"}}`},
			[]string{"node 22.23.5 (package.json engines.node) -> nodejs_22"}},
		{"engines exact other patch", map[string]string{"package.json": `{"engines":{"node":"22.5.0"}}`},
			[]string{"could not map node 22.5.0 (package.json engines.node)"}},
		{"engines open range is not mapped", map[string]string{"package.json": `{"engines":{"node":">=22"}}`},
			[]string{"could not map node >=22 (package.json engines.node)"}},
		{"engines or-range is not mapped", map[string]string{"package.json": `{"engines":{"node":"22 || 24"}}`},
			[]string{"could not map node 22 || 24 (package.json engines.node)"}},
		{"nvmrc beats engines", map[string]string{".nvmrc": "24", "package.json": `{"engines":{"node":"22"}}`},
			[]string{"node 24 (.nvmrc) -> nodejs_24"}},
		{"package.json that is not json", map[string]string{"package.json": `{`},
			[]string{"could not map node (package.json): "}},
		{"python minor only", map[string]string{".python-version": "3.14"},
			[]string{"python 3.14 (.python-version) -> python314"}},
		{"python first line of several", map[string]string{".python-version": "# pyenv\n3.13.18\n3.12.1\n"},
			[]string{"python 3.13.18 (.python-version) -> python313"}},
		{"python 3.10 is gone from nixpkgs", map[string]string{".python-version": "3.10.1"},
			[]string{"could not map python 3.10.1 (.python-version)"}},
		{"python exact patch the table does not carry", map[string]string{".python-version": "3.12.4"},
			[]string{"could not map python 3.12.4 (.python-version): the pinned nixpkgs carries 3.12.16"}},
		{"python free threaded", map[string]string{".python-version": "3.13t"},
			[]string{"could not map python 3.13t (.python-version)"}},
		{"rust stable", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\n"},
			[]string{"rust stable (rust-toolchain.toml) -> rustc, cargo"}},
		{"rust exact version the table carries", map[string]string{"rust-toolchain": "1.99.1"},
			[]string{"rust 1.99.1 (rust-toolchain) -> rustc, cargo"}},
		{"rust exact version it does not", map[string]string{"rust-toolchain": "1.70.0"},
			[]string{"could not map rust 1.70.0 (rust-toolchain)"}},
		{"legacy rust-toolchain beats the toml, as rustup reads it", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\n", "rust-toolchain": "nightly"},
			[]string{"could not map rust nightly (rust-toolchain)"}},
		{"node mapped but package.json unreadable", map[string]string{".nvmrc": "22", "package.json": "{" + strings.Repeat(" ", 300_000) + "}"},
			[]string{"node 22 (.nvmrc) -> nodejs_22", "could not map node (package.json): test and lint steps skipped"}},
		{"rust toml without a channel", map[string]string{"rust-toolchain.toml": "[toolchain]\ncomponents = [\"clippy\"]\n"},
			[]string{"could not map rust (rust-toolchain.toml): no channel"}},
		{"asdf fills only what no file pinned", map[string]string{"go.mod": "module m\ngo 1.26\n", ".tool-versions": "golang 1.25.0\nnodejs 22.23.5\n"},
			[]string{"go 1.26 (go.mod go) -> go_1_26", "node 22.23.5 (.tool-versions nodejs) -> nodejs_22", "ignored golang 1.25.0 (.tool-versions): go.mod pins go 1.26"}},
		{"asdf takes the first version of a fallback list", map[string]string{".tool-versions": "python 3.12.16 3.11.4 # comment\n"},
			[]string{"python 3.12.16 (.tool-versions python) -> python312"}},
		{"asdf go is exact, not a floor", map[string]string{".tool-versions": "golang 1.26.4\n"},
			[]string{"could not map go 1.26.4 (.tool-versions golang)"}},
		{"a pin that is a directory", map[string]string{".nvmrc/x": "1"},
			[]string{"could not map node (.nvmrc)"}},
		{"asdf tools the table has no entry for are reported", map[string]string{".tool-versions": "terraform 1.9.0\n"},
			[]string{"could not map terraform 1.9.0 (.tool-versions): no mapping for this tool"}},
		{"go line raised above an older toolchain line", map[string]string{"go.mod": "module m\ngo 1.27.0\ntoolchain go1.26.8\n"},
			[]string{"go 1.27.0 (go.mod go) -> go_1_27"}},
		{"go line below the toolchain line", map[string]string{"go.mod": "module m\ngo 1.26.0\ntoolchain go1.26.8\n"},
			[]string{"go 1.26.8 (go.mod toolchain) -> go_1_26"}},
		{"packageManager pnpm is not mapped", map[string]string{".nvmrc": "22", "package.json": `{"packageManager":"pnpm@12.9.0+sha512.abc","scripts":{"test":"x"}}`},
			[]string{"node 22 (.nvmrc) -> nodejs_22", "could not map pnpm 12.9.0 (package.json): only npm is mapped; test and lint steps skipped"}},
		{"packageManager with no mapping", map[string]string{".nvmrc": "22", "package.json": `{"packageManager":"bun@1.2.0","scripts":{"test":"x"}}`},
			[]string{"could not map bun 1.2.0 (package.json): only npm is mapped"}},
		{"packageManager npm with a version", map[string]string{".nvmrc": "22", "package.json": `{"packageManager":"npm@10.0.0","scripts":{"test":"x"}}`},
			[]string{"could not map npm 10.0.0 (package.json): npm comes with node"}},
		{"pnpm lockfile", map[string]string{".nvmrc": "22", "pnpm-lock.yaml": "", "package.json": `{"scripts":{"test":"x"}}`},
			[]string{"could not map pnpm (pnpm-lock.yaml): only npm is mapped"}},
		{"bun lockfile", map[string]string{".nvmrc": "22", "bun.lock": "", "package.json": `{"scripts":{"test":"bun test"}}`},
			[]string{"could not map bun (bun.lock): only npm is mapped"}},
		{"bun asdf pin", map[string]string{".nvmrc": "22", ".tool-versions": "bun 1.2.0\n", "package.json": `{"scripts":{"test":"bun test"}}`},
			[]string{"could not map bun 1.2.0 (.tool-versions): only npm is mapped"}},
		{"rust components are reported, not dropped", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\ncomponents = [\"clippy\"]\ntargets = [\"wasm32-unknown-unknown\"]\n"},
			[]string{"rust stable (rust-toolchain.toml) -> rustc, cargo", "could not map rust components and targets clippy, wasm32-unknown-unknown (rust-toolchain.toml)"}},
		{"engines the chosen node is outside of", map[string]string{".nvmrc": "22", "package.json": `{"engines":{"node":"~22.5.0"},"scripts":{"test":"x"}}`},
			[]string{"could not map node ~22.5.0 (package.json engines.node): does not admit nodejs_22 22.23.5, chosen from .nvmrc; test and lint steps skipped"}},
		{"engines a floor the chosen node meets", map[string]string{".nvmrc": "22", "package.json": `{"engines":{"node":">=18"},"scripts":{"test":"x"}}`},
			[]string{"node 22 (.nvmrc) -> nodejs_22"}},
		{"engines a range that cannot be read skips the steps", map[string]string{".nvmrc": "22", "package.json": `{"engines":{"node":"18 || 20"},"scripts":{"test":"x"}}`},
			[]string{"could not map node 18 || 20 (package.json engines.node): a range this package cannot read, so nodejs_22 22.23.5 cannot be shown to meet it; test and lint steps skipped"}},
		{"engines tilde major excludes the chosen node", map[string]string{".nvmrc": "24", "package.json": `{"engines":{"node":"~22"},"scripts":{"test":"x"}}`},
			[]string{"does not admit nodejs_24"}},
		{"asdf node pin beats an engines range it meets", map[string]string{".tool-versions": "nodejs 22.23.5\n", "package.json": `{"engines":{"node":">=18"},"scripts":{"test":"x"}}`},
			[]string{"node 22.23.5 (.tool-versions nodejs) -> nodejs_22"}},
		{"extra interpreters in .python-version are reported", map[string]string{".python-version": "3.13.18\n3.12.1\n"},
			[]string{"ignored python 3.12.1 (.python-version): only the first version in the file is used"}},
		{"extra asdf fallbacks are reported", map[string]string{".tool-versions": "python 3.12.16 3.11.4\n"},
			[]string{"ignored python 3.11.4 (.tool-versions python): only the first version in the file is used"}},
		{"nvmrc with an inline comment", map[string]string{".nvmrc": "22 # lts\n"},
			[]string{"node 22 (.nvmrc) -> nodejs_22"}},
		{"exact asdf go pin the go.mod floor hides", map[string]string{"go.mod": "module m\ngo 1.26.4\n", ".tool-versions": "golang 1.26.4\n"},
			[]string{"could not map go 1.26.4 (.tool-versions golang): the pinned nixpkgs carries 1.26.11"}},
		{"asdf go below the floor is reported", map[string]string{"go.mod": "module m\ngo 1.27.3\n", ".tool-versions": "golang 1.26.11\n"},
			[]string{"go 1.27.3 (go.mod go) -> go_1_27", "ignored golang 1.26.11 (.tool-versions)"}},
		{"asdf nodejs system leaves engines in charge", map[string]string{".tool-versions": "nodejs system\n", "package.json": `{"engines":{"node":"22.23.5"}}`},
			[]string{"node 22.23.5 (package.json engines.node) -> nodejs_22", "ignored nodejs system (.tool-versions)"}},
		{"engines caret with a leading space", map[string]string{".nvmrc": "24", "package.json": `{"engines":{"node":" ^22.0.0"},"scripts":{"test":"x"}}`},
			[]string{"does not admit nodejs_24"}},
		{"exact asdf go above the go.mod floor is the version", map[string]string{"go.mod": "module m\ngo 1.25.0\n", ".tool-versions": "golang 1.26.11\n"},
			[]string{"go 1.26.11 (.tool-versions golang) -> go_1_26"}},
		{"asdf go below the go.mod floor is ignored", map[string]string{"go.mod": "module m\ngo 1.27.0\n", ".tool-versions": "golang 1.26.11\n"},
			[]string{"go 1.27.0 (go.mod go) -> go_1_27", "ignored golang 1.26.11 (.tool-versions)"}},
		{"asdf npm pin", map[string]string{".nvmrc": "22", ".tool-versions": "npm 10.0.0\n", "package.json": `{"scripts":{"test":"x"}}`},
			[]string{"could not map npm 10.0.0 (.tool-versions): npm comes with node"}},
		{"go.work floor above go.mod", map[string]string{"go.mod": "module m\ngo 1.26.4\n", "go.work": "go 1.27.3\nuse .\n"},
			[]string{"go 1.27.3 (go.work go) -> go_1_27"}},
		{"go.work below go.mod is stale", map[string]string{"go.mod": "module m\ngo 1.27.0\n", "go.work": "go 1.26.4\nuse .\n"},
			[]string{"could not map go (go.work): go.work declares a go line below go.mod's go 1.27.0; run go work sync"}},
		{"go.work with a version the table lacks", map[string]string{"go.mod": "module m\ngo 1.26.4\n", "go.work": "go 1.30.0\nuse .\n"},
			[]string{"could not map go 1.30.0 (go.work go)"}},
		{"npm lockfile outranks an asdf pnpm pin", map[string]string{".nvmrc": "22", "package-lock.json": "{}", ".tool-versions": "pnpm 12.9.0\n", "package.json": `{"scripts":{"test":"x"}}`},
			[]string{"node 22 (.nvmrc) -> nodejs_22", "could not map pnpm 12.9.0 (.tool-versions)"}},
		{"go.work at a multi-module root with no go.mod", map[string]string{"go.work": "go 1.27.3\nuse ./a\n", "a/go.mod": "module a\ngo 1.27.3\n"},
			[]string{"go 1.27.3 (a/go.mod go) -> go_1_27"}},
		{"npm lockfile with an asdf npm pin", map[string]string{".nvmrc": "22", "package-lock.json": "{}", ".tool-versions": "npm 10.0.0\n", "package.json": `{"scripts":{"test":"x"}}`},
			[]string{"could not map npm 10.0.0 (.tool-versions): npm comes with node"}},
		{"go.work lists the modules to test", map[string]string{"go.mod": "module m\ngo 1.26.4\n", "go.work": "go 1.26.4\nuse (\n\t./api\n\t./cli\n)\n", "api/go.mod": "module api\ngo 1.26.4\n", "cli/go.mod": "module cli\ngo 1.26.4\n"},
			[]string{"go 1.26.4 (cli/go.mod go) -> go_1_26"}},
		{"go.work use entry that is not a plain relative directory", map[string]string{"go.mod": "module m\ngo 1.26.4\n", "go.work": "go 1.26.4\nuse ../outside\n"},
			[]string{"could not map go (go.work): test step skipped: the use entries are not plain relative directories"}},
		{"go.work floor comes from the modules it uses, not an unlisted root go.mod", map[string]string{"go.mod": "module root\ngo 1.27.0\n", "go.work": "go 1.26.4\nuse ./api\n", "api/go.mod": "module api\ngo 1.26.4\n"},
			[]string{"go 1.26.4 (api/go.mod go) -> go_1_26"}},
		{"a used module raises the floor", map[string]string{"go.work": "go 1.27.0\nuse ./api\n", "api/go.mod": "module api\ngo 1.27.0\n"},
			[]string{"go 1.27.0 (api/go.mod go) -> go_1_27"}},
		{"asdf go meets the workspace, not the unlisted root", map[string]string{"go.mod": "module root\ngo 1.27.0\n", "go.work": "go 1.26.4\nuse ./api\n", "api/go.mod": "module api\ngo 1.26.4\n", ".tool-versions": "golang 1.26.11\n"},
			[]string{"go 1.26.11 (.tool-versions golang) -> go_1_26"}},
		{"a quoted use path with a space skips the step with a finding", map[string]string{"go.work": "go 1.26.4\nuse ./api\nuse \"./web client\"\n"},
			[]string{"could not map go (go.work): test step skipped"}},
		{"a member's toolchain line does not raise the compiler", map[string]string{"go.work": "go 1.26.4\nuse ./api\n", "api/go.mod": "module api\ngo 1.26.4\ntoolchain go1.27.3\n", ".tool-versions": "golang 1.26.11\n"},
			[]string{"go 1.26.11 (.tool-versions golang) -> go_1_26"}},
		{"a dot-prefixed workspace directory is a plain directory", map[string]string{"go.work": "go 1.26.4\nuse ./.ci\n", ".ci/go.mod": "module ci\ngo 1.26.4\n"},
			[]string{"go 1.26.4 (.ci/go.mod go) -> go_1_26"}},
		{"go.work behind a member is refused until synced", map[string]string{"go.work": "go 1.26.4\nuse ./api\n", "api/go.mod": "module api\ngo 1.27.0\n"},
			[]string{"could not map go (go.work): go.work declares a go line below api/go.mod's go 1.27.0; run go work sync"}},
		{"go.work 1.26 is below a member's 1.26.0", map[string]string{"go.work": "go 1.26\nuse ./api\n", "api/go.mod": "module api\ngo 1.26.0\n"},
			[]string{"could not map go (go.work): go.work declares a go line below api/go.mod's go 1.26.0; run go work sync"}},
		{"go.work with a toolchain line and no go line is 1.18 and does not panic", map[string]string{"go.work": "toolchain go1.26.11\nuse .\n", "go.mod": "module m\ngo 1.26.4\n"},
			[]string{"could not map go (go.work): go.work declares a go line below go.mod's go 1.26.4; run go work sync"}},
		{"go.work member directory with no go.mod", map[string]string{"go.work": "go 1.26.4\nuse ./sub\n"},
			[]string{"could not map go (go.work): use ./sub has no go.mod"}},
		{"a workspace member with no go line", map[string]string{"go.work": "go 1.26.4\nuse ./lib\n", "lib/go.mod": "module example.com/lib\n"},
			[]string{"go 1.26.4 (go.work go) -> go_1_26"}},
		{"go.work with no go line is 1.18, below a member", map[string]string{"go.work": "use ./lib\n", "lib/go.mod": "module example.com/lib\ngo 1.26.4\n"},
			[]string{"could not map go (go.work): go.work declares a go line below lib/go.mod's go 1.26.4; run go work sync"}},
		{"yarn lockfile", map[string]string{".nvmrc": "22", "yarn.lock": "", "package.json": `{"scripts":{"test":"x"}}`},
			[]string{"could not map yarn (yarn.lock): only npm is mapped"}},
		{"asdf pnpm pin with no lockfile or field", map[string]string{".tool-versions": "nodejs 22.23.5\npnpm 12.9.0\n", "package.json": `{"scripts":{"test":"x"}}`},
			[]string{"could not map pnpm 12.9.0 (.tool-versions): only npm is mapped", "could not map pnpm 12.9.0 (.tool-versions): no mapping"}},
		{"a golangci-lint asdf pin is reported, not silently dropped", map[string]string{".tool-versions": "golangci-lint 2.1.0\n"},
			[]string{"could not map golangci-lint 2.1.0 (.tool-versions)"}},
		{"empty repository", map[string]string{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for name, body := range tc.files {
				fsys[name] = &fstest.MapFile{Data: []byte(body)}
			}
			got := report(Detect(fsys))
			if len(tc.want) == 0 {
				require.Empty(t, got)
			}
			for _, w := range tc.want {
				require.Contains(t, got, w)
			}
		})
	}
}

func TestStepsOnlyForMappedTools(t *testing.T) {
	// A test script with no node pin proposes no step: it would run with
	// whatever node the machine has, which is the thing the workspace removes.
	fsys := fstest.MapFS{"package.json": {Data: []byte(`{"scripts":{"test":"jest"}}`)}}
	p := Detect(fsys)
	require.Empty(t, p.Steps)
	require.False(t, p.HasToolchain())

	// npm's placeholder test script is not a test.
	fsys = fstest.MapFS{
		".nvmrc":       {Data: []byte("22")},
		"package.json": {Data: []byte(`{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}`)},
	}
	require.Empty(t, Detect(fsys).Steps)
}

func TestRenderNeutralizesHostileVersionText(t *testing.T) {
	// Version text from the repository reaches the flake only inside a
	// one-line comment, so a newline cannot start Nix code.
	p := Plan{Packages: []Package{{Attr: "go_1_26", Comment: "go 1.26\nbuiltins.exec [\"sh\"] # x"}}}
	flake := string(Render(p))
	for _, line := range strings.Split(flake, "\n") {
		if strings.Contains(line, "builtins.exec") {
			require.Contains(t, strings.TrimSpace(line), "# ", "text from the repo must stay in a comment: %q", line)
			require.True(t, strings.Index(line, "#") < strings.Index(line, "builtins.exec"))
		}
	}
}

func TestNixStringEscaping(t *testing.T) {
	require.Equal(t, `"a\"b\\c\${d}\ne"`, nixString("a\"b\\c${d}\ne"))
	require.Equal(t, `"plain"`, nixString("plain"))
}

func TestOversizedFileIsAFindingNotAPanic(t *testing.T) {
	fsys := fstest.MapFS{"go.mod": {Data: []byte("module m\ngo 1.26\n" + strings.Repeat("// x\n", 400_000))}}
	p := Detect(fsys)
	require.Contains(t, report(p), "could not map go (go.mod)")
}

func TestGoStepNeedsAGoModule(t *testing.T) {
	// A go pin from asdf alone may be for tooling, or the module may live in a
	// subdirectory: the toolchain is proposed, the root-level step is not.
	p := Detect(fstest.MapFS{".tool-versions": {Data: []byte("golang 1.26.11\n")}})
	require.Equal(t, []string{"go_1_26", "git"}, attrs(p))
	require.Empty(t, p.Steps)
}

func TestPytestStepCarriesPytest(t *testing.T) {
	p := Detect(os.DirFS(filepath.Join("testdata", "repos", "python")))
	require.Contains(t, string(Render(p)), "(pkgs.python312.withPackages (ps: [ ps.pytest ]))")
	// Without a pytest step, plain interpreter.
	p = Detect(fstest.MapFS{".python-version": {Data: []byte("3.12")}})
	require.NotContains(t, string(Render(p)), "withPackages")
}

func TestSymlinkedPinIsRefusedAndNeverPrinted(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".env"), []byte("TOKEN=ghp_supersecretvalue\n"), 0o600))
	require.NoError(t, os.Symlink(".env", filepath.Join(dir, ".nvmrc")))
	got := report(Detect(os.DirFS(dir)))
	require.Contains(t, got, "could not map node (.nvmrc)")
	require.NotContains(t, got, "ghp_supersecretvalue")
}

func TestNonNpmManagerGetsNoNodeSteps(t *testing.T) {
	for _, fsys := range []fstest.MapFS{
		{".nvmrc": {Data: []byte("22")}, "yarn.lock": {Data: []byte("")}, "package.json": {Data: []byte(`{"scripts":{"test":"x"}}`)}},
		{".nvmrc": {Data: []byte("22")}, "package.json": {Data: []byte(`{"packageManager":"pnpm@12.9.0","scripts":{"test":"x"}}`)}},
		{".nvmrc": {Data: []byte("22")}, ".tool-versions": {Data: []byte("pnpm 10.0.0\n")}, "package.json": {Data: []byte(`{"scripts":{"test":"x"}}`)}},
	} {
		p := Detect(fsys)
		require.Empty(t, p.Steps)
		require.Equal(t, []string{"nodejs_22", "git"}, attrs(p))
	}
}

func TestEnginesConflictSkipsNodeSteps(t *testing.T) {
	for _, engines := range []string{"~22.5.0", "~22", "^22.0.0", " ^22.0.0", "^22", "22.x"} {
		p := Detect(fstest.MapFS{
			".nvmrc":       {Data: []byte("24")},
			"package.json": {Data: []byte(`{"engines":{"node":"` + engines + `"},"scripts":{"test":"x"}}`)},
		})
		require.Empty(t, p.Steps, engines)
	}
	p := Detect(fstest.MapFS{
		".nvmrc":       {Data: []byte("22")},
		"package.json": {Data: []byte(`{"engines":{"node":"~22.5.0"},"scripts":{"test":"x"}}`)},
	})
	require.Empty(t, p.Steps)
	p = Detect(fstest.MapFS{
		".nvmrc":       {Data: []byte("22")},
		"package.json": {Data: []byte(`{"engines":{"node":">=18"},"scripts":{"test":"x"}}`)},
	})
	require.Len(t, p.Steps, 1)
}

func TestEnginesRangeThatCannotBeReadNeverGetsSteps(t *testing.T) {
	p := Detect(fstest.MapFS{
		".nvmrc":       {Data: []byte("22")},
		"package.json": {Data: []byte(`{"engines":{"node":"18 || 20"},"scripts":{"test":"x"}}`)},
	})
	require.Empty(t, p.Steps)
}

func TestAsdfNpmPinGetsNoSteps(t *testing.T) {
	p := Detect(fstest.MapFS{
		".nvmrc":         {Data: []byte("22")},
		".tool-versions": {Data: []byte("npm 10.0.0\n")},
		"package.json":   {Data: []byte(`{"scripts":{"test":"x"}}`)},
	})
	require.Empty(t, p.Steps)
}

func TestGoWorkRaisesTheCompiler(t *testing.T) {
	p := Detect(fstest.MapFS{
		"go.mod":  {Data: []byte("module m\ngo 1.26.4\n")},
		"go.work": {Data: []byte("go 1.27.3\nuse .\n")},
	})
	require.Equal(t, []string{"go_1_27", "git"}, attrs(p))
	p = Detect(fstest.MapFS{
		".nvmrc":            {Data: []byte("22")},
		"package-lock.json": {Data: []byte("{}")},
		".tool-versions":    {Data: []byte("pnpm 12.9.0\n")},
		"package.json":      {Data: []byte(`{"scripts":{"test":"x"}}`)},
	})
	require.Len(t, p.Steps, 1)
}

func TestGoWorkUseEntriesBecomeTestTargets(t *testing.T) {
	steps := func(files map[string]string) []Step {
		fsys := fstest.MapFS{}
		for n, b := range files {
			fsys[n] = &fstest.MapFile{Data: []byte(b)}
		}
		return Detect(fsys).Steps
	}
	want := []Step{{Name: "test", Argv: []string{"go", "test", "./api/...", "./cli/..."}}}
	require.Equal(t, want, steps(map[string]string{"go.work": "go 1.26.4\nuse (\n\t./api\n\t./cli // x\n)\n", "api/go.mod": "module api\ngo 1.26.4\n", "cli/go.mod": "module cli\ngo 1.26.4\n"}))
	require.Equal(t, want, steps(map[string]string{"go.mod": "module unrelated\ngo 1.26.4\n", "go.work": "go 1.26.4\nuse ./api\nuse ./cli\n", "api/go.mod": "module api\ngo 1.26.4\n", "cli/go.mod": "module cli\ngo 1.26.4\n"}))
	require.Equal(t, []Step{{Name: "test", Argv: []string{"go", "test", "./..."}}}, steps(map[string]string{"go.work": "go 1.26.4\nuse .\n", "go.mod": "module m\ngo 1.26.4\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\nuse ../x\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\nuse ./a/../../x\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\nuse ./a/./b\n"}))
	require.Equal(t, []Step{{Name: "test", Argv: []string{"go", "test", "./.ci/..."}}}, steps(map[string]string{"go.work": "go 1.26.4\nuse ./.ci\n", ".ci/go.mod": "module ci\ngo 1.26.4\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\nuse \"./a b\"\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\nuse ./api\nuse \"./web client\"\n"}))
	require.Empty(t, steps(map[string]string{"go.work": "go 1.26.4\nuse (\n\t./api\n\t\"./web client\"\n)\n"}))
}

func TestGoWorkMemberWithNoGoLineStillGetsItsTestTarget(t *testing.T) {
	p := Detect(fstest.MapFS{
		"go.work":    {Data: []byte("go 1.26.4\nuse ./lib\n")},
		"lib/go.mod": {Data: []byte("module example.com/lib\n")},
	})
	require.Equal(t, []string{"go_1_26", "git"}, attrs(p))
	require.Equal(t, []Step{{Name: "test", Argv: []string{"go", "test", "./lib/..."}}}, p.Steps)
}

func TestGoWorkUseBlockWithoutASpace(t *testing.T) {
	p := Detect(fstest.MapFS{
		"go.work":    {Data: []byte("go 1.26.4\nuse ./api\nuse(\n\t./cli\n)\n")},
		"api/go.mod": {Data: []byte("module api\ngo 1.26.4\n")},
		"cli/go.mod": {Data: []byte("module cli\ngo 1.26.4\n")},
	})
	require.Equal(t, []Step{{Name: "test", Argv: []string{"go", "test", "./api/...", "./cli/..."}}}, p.Steps)
}
