// jade:ring local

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

package cidiscover

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The fixtures are written to a temp dir rather than checked in, so no
// .github/workflows file under testdata is ever mistaken for a real workflow.
var fixtures = map[string]map[string]string{
	// Two `go test ./...` jobs in different directories, a matrix whose
	// variants differ only in CGO_ENABLED, a catalog-known and an unknown
	// action, a secret and services input, a reusable workflow, a piped
	// command, and a .yaml workflow.
	"actions": {
		"go.mod": "module example.com/widget\n",
		".github/workflows/ci.yaml": `name: ci
on: [push]
env:
  GOFLAGS: -mod=readonly
jobs:
  unit:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        cgo: ["0", "1"]
    env:
      CGO_ENABLED: ${{ matrix.cgo }}
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
  api:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: api
    steps:
      - run: |
          go vet ./...
          go test ./...
      - uses: aquasecurity/trivy-action@0.28.0
      - uses: some-org/custom-check@v1
  integration:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres
    steps:
      - run: go test -tags integration ./...
        env:
          DB_PASSWORD: ${{ secrets.DB_PASSWORD }}
      - run: go test ./... | tee out.txt
  shared:
    uses: acme/workflows/.github/workflows/scan.yml@main
`,
	},
	// An undefined variable (may be a masked secret), a cd in
	// before_script, an include and an extends, a make target from CI.
	"glci": {
		".gitlab-ci.yml": `variables:
  GOFLAGS: -mod=readonly
include:
  - template: Security/SAST.gitlab-ci.yml
stages: [test]
.base:
  image: golang
test:
  stage: test
  before_script:
    - cd service
  script:
    - go test ./...
    - gitleaks detect --source . --log-opts "$SCAN_RANGE"
lint:
  extends: .base
  script:
    - make lint
`,
	},
	// No CI: make test and make lint are offered as gap answers, never
	// transposed. A Jenkinsfile is named as found and not read.
	"make": {
		"go.mod":      "module example.com/tool\n",
		"Jenkinsfile": "pipeline {}\n",
		"Makefile": `.PHONY: build test lint
GO := go
build:
	$(GO) build ./...
test:
	$(GO) test ./...
lint: vet
vet:
	$(GO) vet ./...
`,
	},
}

func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDiscoverGolden(t *testing.T) {
	for name, files := range fixtures {
		t.Run(name, func(t *testing.T) {
			o := Options{}
			if name == "make" {
				o.Declined = []string{"sbom"} // a remembered no is not asked again
			}
			rep, err := Discover(writeFixture(t, files), o)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(rep, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			// The golden is written by hand: a changed report is printed in
			// full, read line by line, and only then copied over.
			golden := filepath.Join("testdata", name+".golden.json")
			want, err := os.ReadFile(golden)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("report differs from %s (review it, then copy it there):\n%s", golden, got)
			}
			checkInvariants(t, rep, files)
		})
	}
}

// checkInvariants holds for every report: each transposed step names a
// source line that exists and holds its command, nothing starts in Block,
// and every command not placed says why.
func checkInvariants(t *testing.T, rep *Report, files map[string]string) {
	t.Helper()
	for _, s := range rep.Steps {
		if s.Mode != ModeWarn {
			t.Errorf("step %s mode %q, want warn", s.Name, s.Mode)
		}
		file, line, ok := strings.Cut(s.Source, ":")
		n, err := strconv.Atoi(line)
		if !ok || err != nil {
			t.Errorf("step %s source %q is not file:line", s.Name, s.Source)
			continue
		}
		lines := strings.Split(files[file], "\n")
		if n < 1 || n > len(lines) {
			t.Errorf("step %s source %s is past the end of %s", s.Name, s.Source, file)
			continue
		}
		want := s.Uses
		if len(s.Argv) > 0 {
			want = s.Argv[0]
		}
		// The source is the line a command starts on; a `\` continues it.
		text := lines[n-1]
		for i := n; strings.HasSuffix(strings.TrimSpace(lines[i-1]), "\\") && i < len(lines); i++ {
			text += lines[i]
		}
		if !strings.Contains(text, want) {
			t.Errorf("step %s: %s is %q, which does not hold %q", s.Name, s.Source, text, want)
		}
	}
	for _, b := range rep.Baseline {
		if b.Mode == "block" && b.Preset != "signed" {
			t.Errorf("baseline %s is block; only signed is", b.Preset)
		}
	}
	for _, np := range rep.NotPlaced {
		if np.Reason == "" {
			t.Errorf("%s not placed with no reason", np.Source)
		}
	}
}

// Matrix variants are distinct steps: same argv, directory and commit, a
// different CGO_ENABLED.
func TestMatrixVariantsAreDistinctSteps(t *testing.T) {
	rep, err := Discover(writeFixture(t, fixtures["actions"]), Options{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, s := range rep.Steps {
		if !strings.HasPrefix(s.Name, "ci.unit.") {
			continue
		}
		if prev, dup := seen[s.Env["CGO_ENABLED"]]; dup {
			t.Errorf("steps %s and %s share CGO_ENABLED=%s", prev, s.Name, s.Env["CGO_ENABLED"])
		}
		seen[s.Env["CGO_ENABLED"]] = s.Name
	}
	if len(seen) != 2 || seen["0"] == "" || seen["1"] == "" {
		t.Errorf("unit variants = %v, want one step for CGO_ENABLED 0 and one for 1", seen)
	}
}

// Discovery never reaches the network: no non-test file imports a network
// package (the catalog match also runs with NoNetworkProbes and Offline).
func TestDiscoveryImportsNoNetwork(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		pf, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range pf.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "net" || strings.HasPrefix(p, "net/") || strings.Contains(p, "http") {
				t.Errorf("%s imports %s", f, p)
			}
		}
	}
}

// Judge's own tree: discovery reads it without error and every step it
// transposes points at a real line holding its command.
func TestDiscoverJudge(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".github", "workflows")); err != nil {
		t.Skip("not inside the judge monorepo")
	}
	rep, err := Discover(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps)+len(rep.NotPlaced) == 0 {
		t.Fatal("found no commands in judge's workflows")
	}
	files := map[string]string{}
	for _, s := range rep.Steps {
		file, _, _ := strings.Cut(s.Source, ":")
		if _, ok := files[file]; !ok {
			b, err := os.ReadFile(filepath.Join(root, file))
			if err != nil {
				t.Fatal(err)
			}
			files[file] = string(b)
		}
	}
	checkInvariants(t, rep, files)
	t.Logf("judge: %d steps, %d not placed, %d actions, %d delegated", len(rep.Steps), len(rep.NotPlaced), len(rep.Actions), len(rep.Delegated))
	// Why commands were not placed, by reason class: the number to watch
	// when the reader learns a new construct.
	reasons := map[string]int{}
	for _, np := range rep.NotPlaced {
		class, _, _ := strings.Cut(np.Reason, ":")
		if strings.HasPrefix(class, "no catalog tool matches") {
			class = "no catalog tool matches"
		}
		reasons[class]++
	}
	for class, n := range reasons {
		t.Logf("judge not placed: %6d %s", n, class)
	}
}

func TestSplitSegmentsRefusesWhatItCannotModel(t *testing.T) {
	for _, line := range []string{"go test ./... | tee x", "go test || true", "echo $(date)", "make &", "go test > out"} {
		if _, problem := splitSegments(line); problem == "" {
			t.Errorf("%q split without a problem", line)
		}
	}
	segs, problem := splitSegments(`cd api && go test "./..." ; echo 'a;b' # c`)
	if problem != "" || len(segs) != 3 || segs[2] != `echo 'a;b'` {
		t.Errorf("segments = %q (%s)", segs, problem)
	}
}
