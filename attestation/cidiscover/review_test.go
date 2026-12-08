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
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/detection"
)

func discoverWorkflow(t *testing.T, wf string) *Report {
	t.Helper()
	rep, err := Discover(writeFixture(t, map[string]string{".github/workflows/ci.yml": wf}), Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// A command inside a here-document is data, and one inside a block is
// conditional: neither is transposed, and neither covers a goal.
func TestHereDocsAndBlocksAreNotTransposed(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cat > notes.sh <<EOF
          go test ./...
          EOF
          if [ -n "$RUN" ]; then
            go test ./...
          fi
          for p in a b; do go test ./$p; done
          check() {
            go test ./...
          }
`)
	if len(rep.Steps) != 0 {
		t.Errorf("transposed %d steps from data and conditional lines: %+v", len(rep.Steps), rep.Steps)
	}
	if rep.Goals[0].CoveredBy != "" {
		t.Errorf("tests goal covered by %q", rep.Goals[0].CoveredBy)
	}
	for _, np := range rep.NotPlaced {
		if strings.HasPrefix(np.Text, "go test") && np.Reason == "" {
			t.Errorf("%s has no reason", np.Source)
		}
	}
}

// An exported variable is in the environment of every later command.
func TestExportReachesTheStepEnvironment(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          export CGO_ENABLED=0
          go test ./...
`)
	if len(rep.Steps) != 1 || rep.Steps[0].Env["CGO_ENABLED"] != "0" {
		t.Fatalf("steps = %+v, want one go test with CGO_ENABLED=0", rep.Steps)
	}
}

// An action is a catalog tool only under its upstream owner.
func TestActionIdentityIsTheFullPath(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: someone-else/trivy-action@v1
      - uses: github/codeql-action/init@v3
      - uses: github/codeql-action/analyze@v3
`)
	if len(rep.Steps) != 1 || rep.Steps[0].Tool != "codeql" {
		t.Errorf("steps = %+v, want only codeql analyze", rep.Steps)
	}
	if len(rep.Actions) != 2 {
		t.Errorf("actions not transposed = %+v, want the impostor and codeql init", rep.Actions)
	}
	for action, tool := range knownActions {
		if det, _, err := detection.Default().Lookup(tool); err != nil || det == nil {
			t.Errorf("knownActions[%s] = %s, which the catalog does not have", action, tool)
		}
	}
}

// A later include never extends a combination an earlier include created.
func TestMatrixIncludeExtendsOnlyTheOriginalCombinations(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [linux]
        include:
          - os: windows
            suite: a
          - os: windows
            suite: b
    steps:
      - run: go test ./...
`)
	got := make([]string, 0, len(rep.Steps))
	for _, s := range rep.Steps {
		got = append(got, s.Matrix["os"]+"/"+s.Matrix["suite"])
	}
	if strings.Join(got, ",") != "linux/,windows/a,windows/b" {
		t.Errorf("variants = %v, want linux/, windows/a, windows/b", got)
	}
}

// A matrix past GitHub's own 256-job limit is reported before it is built.
func TestMatrixPastTheLimitIsNotExpanded(t *testing.T) {
	vals := "[" + strings.Repeat("x,", 99) + "x]"
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        a: `+vals+`
        b: `+vals+`
        c: `+vals+`
    steps:
      - run: go test ./...
`)
	if len(rep.Steps) != 0 || len(rep.NotPlaced) != 1 || !strings.Contains(rep.NotPlaced[0].Reason, "256") {
		t.Errorf("steps %d, not placed %+v", len(rep.Steps), rep.NotPlaced)
	}
}

// ${{ env.X }} reads the layers outside the one that sets it, so the
// result does not depend on map order.
func TestEnvLayersResolveAgainstTheOuterLayer(t *testing.T) {
	for i := 0; i < 20; i++ {
		rep := discoverWorkflow(t, `on: push
env:
  MODE: outer
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      MODE: job
      OTHER: ${{ env.MODE }}
    steps:
      - run: go test ./...
`)
		if got := rep.Steps[0].Env["OTHER"]; got != "outer" {
			t.Fatalf("run %d: OTHER = %q, want outer", i, got)
		}
	}
}

// A GitLab job that extends another is not transposed: the parent may move
// its directory or add services.
func TestGitLabExtendsIsNotTransposed(t *testing.T) {
	rep, err := Discover(writeFixture(t, map[string]string{".gitlab-ci.yml": `.parent:
  before_script:
    - cd service
child:
  extends: .parent
  script:
    - go test ./...
`}), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps) != 0 || len(rep.Delegated) != 1 {
		t.Errorf("steps %+v, delegated %+v", rep.Steps, rep.Delegated)
	}
}

// Round 2. A step under if: may not run, so alone it covers no goal.
func TestConditionalStepsDoNotCoverAGoal(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - if: ${{ false }}
        run: go test ./...
`)
	if len(rep.Steps) != 1 || rep.Steps[0].Condition == "" {
		t.Fatalf("steps = %+v, want one with its condition", rep.Steps)
	}
	if g := rep.Goals[0]; g.CoveredBy != "" || !g.CoverageUnknown {
		t.Errorf("tests goal = %+v, want uncovered with coverage unknown", g)
	}
}

// An action's inputs are part of what it checks.
func TestActionInputsAreInTheStep(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-ref: ./api
      - uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-ref: ./web
`)
	if len(rep.Steps) != 2 || rep.Steps[0].With["scan-ref"] != "./api" || rep.Steps[1].With["scan-ref"] != "./web" {
		t.Errorf("steps = %+v, want two trivy steps told apart by scan-ref", rep.Steps)
	}
}

// A block opened on a line the reader refuses still makes its body
// conditional, and a stray fi never leaves depth below zero.
func TestBlockOnARefusedLineIsTracked(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          if grep -q enabled config 2>/dev/null; then
            go test ./...
          fi
          fi
          go vet ./...
`)
	if len(rep.Steps) != 1 || rep.Steps[0].Tool != "go-vet" {
		t.Errorf("steps = %+v, want only the unconditional go vet", rep.Steps)
	}
}

// A value exported from a CI variable makes later commands CI-only.
func TestExportedCIValueKeepsItsOrigin(t *testing.T) {
	rep, err := Discover(writeFixture(t, map[string]string{".gitlab-ci.yml": `test:
  script:
    - export GOFLAGS="$CI_JOB_ID"
    - go test ./...
`}), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps) != 1 || rep.Steps[0].Functionary != FunctionaryCI {
		t.Errorf("steps = %+v, want one CI-only go test", rep.Steps)
	}
}

// An include-only matrix past the limit is reported too.
func TestIncludeOnlyMatrixPastTheLimitIsNotExpanded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxVariants+1; i++ {
		fmt.Fprintf(&b, "          - n: \"v%d\"\n", i)
	}
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        include:
`+b.String()+`    steps:
      - run: go test ./...
`)
	if len(rep.Steps) != 0 || len(rep.NotPlaced) != 1 || !strings.Contains(rep.NotPlaced[0].Reason, "256") {
		t.Errorf("steps %d, not placed %+v", len(rep.Steps), rep.NotPlaced)
	}
}

// An apostrophe in a comment opens no quote (a regression the quote-mask
// refactor introduced, caught on judge's own workflows: 694 lines misread).
func TestApostropheInACommentIsNotAQuote(t *testing.T) {
	rep := discoverWorkflow(t, `on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          # don't skip the suite
          go test ./... # it's the gate
`)
	if len(rep.Steps) != 1 || len(rep.NotPlaced) != 0 {
		t.Errorf("steps %+v, not placed %+v", rep.Steps, rep.NotPlaced)
	}
}

// A job named spec in a pipeline body is a job: only a lone spec key, a
// component header with no pipeline, is skipped.
func TestGitLabJobNamedSpecAfterAHeaderIsRead(t *testing.T) {
	read := func(body string) *Report {
		rep, err := Discover(writeFixture(t, map[string]string{".gitlab-ci.yml": body}), Options{})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	rep := read("spec:\n  inputs: {}\n---\nspec:\n  script:\n    - go test ./...\n")
	if len(rep.Steps) != 1 || rep.Steps[0].Argv[0] != "go" || rep.Steps[0].Source != ".gitlab-ci.yml:6" {
		t.Fatalf("a job named spec after the header was not read at its line: %+v", rep.Steps)
	}
	lone := read("spec:\n  inputs: {}\n")
	if len(lone.Steps) != 0 || len(lone.NotPlaced) == 0 {
		t.Errorf("a lone spec header is no pipeline and must be reported: %+v", lone)
	}
}
