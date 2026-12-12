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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func draftOfFiles(t *testing.T, files map[string]string, o DraftOptions) (*Report, *Draft) {
	t.Helper()
	rep, err := Discover(writeFixture(t, files), Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := rep.Draft(o)
	if err != nil {
		t.Fatal(err)
	}
	return rep, d
}

// Real workflows (cli/cli's copilot-setup-steps.yml) install a tool at a
// version a command substitution produced. The shell fills the version in at
// run time, so the argv that runs is not the argv that was read; pinning the
// literal text would write a step no run could satisfy.
func TestDraftOmitsACommandTheShellExpandsAtRunTime(t *testing.T) {
	_, d := draftOfFiles(t, map[string]string{
		".github/workflows/setup.yml": `name: setup
on: [push]
jobs:
  setup:
    runs-on: ubuntu-latest
    steps:
      - run: |
          version="$(cat .tool-version)"
          go install "example.com/tool@${version}"
          go build ./...
`}, testDraftOptions)
	if len(d.Steps) != 1 || d.Steps[0].Argv[0] != "go" || d.Steps[0].Argv[1] != "build" {
		t.Fatalf("only the command with no run-time expansion may be pinned: %+v", d.Steps)
	}
	found := false
	for _, o := range d.Omitted {
		if strings.Contains(o.Reason, "fills in at run time") && strings.Contains(o.Source, "setup.yml:") {
			found = true
		}
	}
	if !found {
		t.Errorf("the go install must be named as left out, with its source: %+v", d.Omitted)
	}
	for name, st := range d.Policy.Steps {
		for _, a := range st.Attestations {
			for _, r := range a.RegoPolicies {
				if strings.Contains(string(r.Module), "${") {
					t.Errorf("step %s pins an unexpanded variable: %s", name, r.Module)
				}
			}
		}
	}
}

// gitlab-org/cli's .gitlab-ci.yml opens with a spec header, a second YAML
// document before the pipeline. Reading only the first found nothing at all
// and said nothing about it.
func TestGitLabSpecHeaderThenPipelineIsRead(t *testing.T) {
	rep, d := draftOfFiles(t, map[string]string{
		".gitlab-ci.yml": `spec:
  inputs:
    flavor:
      default: "x"
---
unit:
  script:
    - go test ./...
`}, DraftOptions{Repo: RepoRef{Host: "gitlab.com", Path: "g/p"}, TrustDomain: "td", TenantID: "t"})
	if len(rep.Steps) != 1 || rep.Steps[0].Source != ".gitlab-ci.yml:8" {
		t.Fatalf("the job after the spec header must be read, at its real line: %+v", rep.Steps)
	}
	if len(d.Steps) != 1 {
		t.Errorf("draft %+v", d.Steps)
	}
}

func TestGitLabFileThatYieldsNothingSaysSo(t *testing.T) {
	for name, body := range map[string]string{
		"no jobs":        "stages: [test]\nvariables:\n  A: b\n",
		"several docs":   "a: 1\n---\nb: 2\n---\nc: 3\n",
		"not a mapping":  "- a\n- b\n",
		"unparsable":     "a: [\n",
		"spec only, one": "spec:\n  inputs: {}\n",
	} {
		rep, _ := draftOfFiles(t, map[string]string{".gitlab-ci.yml": body}, testDraftOptions)
		if len(rep.Steps) != 0 {
			t.Errorf("%s: found steps %+v", name, rep.Steps)
		}
		if len(rep.NotPlaced) == 0 {
			t.Errorf("%s: a CI file that yielded nothing must be reported, not silently empty", name)
		}
	}
}

// The questions are about the gate, not about CI: a goal CI checks only with an
// action the gate cannot run is asked, with a recommendation, and accepting it
// adds the step.
func TestQuestionsFollowTheDraftNotTheCI(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/w\n",
		".github/workflows/q.yml": `name: q
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: github/codeql-action/analyze@v3
`}
	rep, d := draftOfFiles(t, files, testDraftOptions)
	var q *Question
	for i := range d.Questions {
		if d.Questions[i].Goal == "quality" {
			q = &d.Questions[i]
		}
	}
	if q == nil {
		t.Fatalf("quality is checked in CI only by an action the gate cannot run, and must be asked: %+v (covered_by %v)", d.Questions, rep.Goals)
	}
	if !strings.Contains(q.Question, "cannot run") || q.Recommended != "staticcheck" || q.Standard == "" {
		t.Errorf("question %+v", q)
	}
	o := testDraftOptions
	o.Accept = []string{"quality"}
	_, d2 := draftOfFiles(t, files, o)
	if len(d2.Steps) != 1 || d2.Steps[0].Name != "gap.quality" {
		t.Errorf("accepting it adds one step: %+v", d2.Steps)
	}
	for _, q := range d2.Questions {
		if q.Goal == "quality" {
			t.Error("an accepted goal is not asked again")
		}
	}
}

func TestQualityCommandAfterOmittedCodeQL(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		wantQuestions int
	}{
		{"unconditional", "run: staticcheck ./...", 0},
		{"conditional", "if: github.event_name == 'push'\n        run: staticcheck ./...", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, d := draftOfFiles(t, map[string]string{
				"go.mod": "module example.com/w\n",
				".github/workflows/q.yml": `on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: github/codeql-action/analyze@v3
      - ` + tc.command,
			}, testDraftOptions)
			require.Len(t, rep.Steps, 2)
			require.Equal(t, "codeql", rep.Steps[0].Tool)
			require.Len(t, d.Steps, 1)
			require.Equal(t, rep.Steps[1].Name, d.Steps[0].Name)
			require.Equal(t, goalQuality, d.Steps[0].Goal)
			var questions int
			for _, q := range d.Questions {
				if q.Goal == goalQuality {
					questions++
				}
			}
			assert.Equal(t, tc.wantQuestions, questions, "quality questions")

			o := testDraftOptions
			o.Accept = []string{goalQuality}
			accepted, err := rep.Draft(o)
			require.NoError(t, err)
			_, added := accepted.Policy.Steps["gap.quality"]
			assert.Equal(t, tc.wantQuestions == 1, added, "extra quality step")
		})
	}
}

// One discovery repeated gives the same bytes, so the digest a validation
// reports is the digest a proposal shows.
func TestDraftIsDeterministic(t *testing.T) {
	rep, err := Discover(writeFixture(t, fixtures["actions"]), Options{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := rep.Draft(testDraftOptions)
	if err != nil {
		t.Fatal(err)
	}
	b, err := rep.Draft(testDraftOptions)
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a.Policy)
	jb, _ := json.Marshal(b.Policy)
	if !bytes.Equal(ja, jb) {
		t.Error("two drafts of one report differ")
	}
}
