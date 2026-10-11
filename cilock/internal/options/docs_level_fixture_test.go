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

package options

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"

	_ "github.com/aflock-ai/rookery/plugins/attestors/alps-evidence"
	_ "github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	_ "github.com/aflock-ai/rookery/plugins/attestors/environment"
	_ "github.com/aflock-ai/rookery/plugins/attestors/git"
	_ "github.com/aflock-ai/rookery/plugins/attestors/github"
	_ "github.com/aflock-ai/rookery/plugins/attestors/slsa"
)

// reach-a-supported-level (#12201, docs audit) says what a policy must require
// for each level, then gives one command per environment and a verification
// that turns that command's bundle into the policy. These fixtures hold every
// documented command to the page's own requirements: the step the verification
// reads, the bundle file it is derived from, and attestors that produce what
// the level table requires. The signing half (CA, TSA, upload) is held by
// TestDocumentedPlatformSigningMatchesTheResolver.

// levelRequirements reads the level table: the predicate type SLSA Build L1
// requires, and the attestors ALPS 0 requires.
func levelRequirements(t *testing.T, doc string) (provenanceType string, alps0 []string) {
	t.Helper()
	row := func(level string) string {
		m := regexp.MustCompile(`(?m)^\| ` + regexp.QuoteMeta(level) + ` \| (.+) \|$`).FindStringSubmatch(doc)
		if m == nil {
			t.Fatalf("reach-a-supported-level no longer has a %q row in the level table", level)
		}
		return m[1]
	}
	ticks := regexp.MustCompile("`([^`]+)`")
	l1 := ticks.FindAllStringSubmatch(row("SLSA Build L1"), -1)
	if len(l1) != 1 {
		t.Fatalf("the SLSA Build L1 row names %d predicate types, want exactly one", len(l1))
	}
	for _, m := range ticks.FindAllStringSubmatch(row("ALPS 0"), -1) {
		alps0 = append(alps0, m[1])
	}
	if len(alps0) == 0 {
		t.Fatal("the ALPS 0 row names no attestors")
	}
	return l1[0][1], alps0
}

// verifiedStep is the step the page's verification reads from the starter
// policy (`jq '.steps.<step> ...'`).
func verifiedStep(t *testing.T, doc string) string {
	t.Helper()
	m := regexp.MustCompile(`jq '\.steps\.([A-Za-z0-9_-]+) `).FindStringSubmatch(doc)
	if m == nil {
		t.Fatal("reach-a-supported-level no longer reads a step from the starter policy with jq")
	}
	return m[1]
}

// documentedLevelRun is one documented way to produce the level's evidence.
type documentedLevelRun struct {
	where     string
	step      string
	outfile   string
	attestors []string
}

// documentedLevelRuns returns every `cilock run` (bash and PowerShell) and the
// cilock-action block on the page, in page order.
func documentedLevelRuns(t *testing.T, doc string) []documentedLevelRun {
	t.Helper()
	var runs []documentedLevelRun
	for _, m := range docFence.FindAllStringSubmatch(doc, -1) {
		block := strings.NewReplacer("\\\n", " ", "`\n", " ").Replace(m[1])
		for _, line := range strings.Split(block, "\n") {
			// The PowerShell form is `& ".\cilock-…\cilock.exe" run …`; either
			// way the flags start after the second field.
			i := strings.Index(line, "cilock run ")
			if j := strings.Index(line, `cilock.exe" run `); j >= 0 {
				i = j
			}
			if i < 0 {
				continue
			}
			fields := strings.Fields(line[i:])[2:]
			end := slices.Index(fields, "--")
			if end < 0 {
				t.Fatalf("`%s` has no `--` before the wrapped command", strings.TrimSpace(line))
			}
			cmd, ro := newRunCmd(t)
			if err := cmd.ParseFlags(fields[:end]); err != nil {
				t.Fatalf("documented flags %q do not parse: %v", fields[:end], err)
			}
			runs = append(runs, documentedLevelRun{
				where: strings.TrimSpace(line), step: ro.StepName, outfile: ro.OutFilePath,
				attestors: ro.Attestations,
			})
		}
		if strings.Contains(m[1], "cilock-action@") {
			get := func(key string) string {
				v := regexp.MustCompile(`(?m)^\s+` + key + `: (.+)$`).FindStringSubmatch(m[1])
				if v == nil {
					t.Fatalf("the cilock-action block no longer sets %s", key)
				}
				return strings.Trim(strings.TrimSpace(v[1]), `"`)
			}
			runs = append(runs, documentedLevelRun{
				where: "cilock-action block", step: get("step"), outfile: get("outfile"),
				attestors: strings.Fields(get("attestations")),
			})
		}
	}
	return runs
}

func TestDocumentedLevelCommandsRecordWhatTheLevelTableRequires(t *testing.T) {
	doc := readDoc(t, "guides/reach-a-supported-level.md")
	provenanceType, alps0 := levelRequirements(t, doc)
	step := verifiedStep(t, doc)

	runs := documentedLevelRuns(t, doc)
	// The GitHub Action, Windows, GitLab/Buildkite/CircleCI, public Sigstore,
	// signing-key and enrolled-agent sections each document one. Fewer means a
	// section's command stopped matching, and the fixture would pass on less.
	if len(runs) < 6 {
		t.Fatalf("found %d documented level commands, want at least 6", len(runs))
	}

	for k, r := range runs {
		t.Run(fmt.Sprintf("documented command %d", k+1), func(t *testing.T) {
			t.Logf("%s", r.where)
			if r.step != step {
				t.Errorf("records step %q, but the verification reads .steps.%s: from-bundles takes the recorded step name", r.step, step)
			}
			// from-bundles falls back to the file name when a bundle records no
			// step, and the page says to keep the file name, so the two agree.
			if base := filepath.Base(r.outfile); base != r.step+".bundle.json" {
				t.Errorf("writes %q; the page's verification expects %s.bundle.json", base, r.step)
			}
			types := map[string]bool{}
			for _, name := range r.attestors {
				a, err := attestation.GetAttestor(name)
				if err != nil {
					t.Fatalf("names attestor %q, which cilock does not register: %v", name, err)
				}
				types[a.Type()] = true
			}
			if !types[provenanceType] {
				t.Errorf("attestors %v produce no %s, which SLSA Build L1 requires", r.attestors, provenanceType)
			}
			for _, want := range alps0 {
				// cilock run records command-run on every run; the others must be named.
				if want != "command-run" && !slices.Contains(r.attestors, want) {
					t.Errorf("attestors %v omit %q, which ALPS 0 requires", r.attestors, want)
				}
				if _, err := attestation.GetAttestor(want); err != nil {
					t.Errorf("ALPS 0 requires %q, which cilock does not register: %v", want, err)
				}
			}
		})
	}

	// The GitLab, Buildkite and CircleCI command must keep its step and
	// attestors once resolved under each identity it is documented for.
	perCI := documentedRunFlags(t, "reach-a-supported-level", doc, "-a environment,git,slsa", "-o build.bundle.json")
	for _, id := range []ciIdentity{gitLabJob, buildkiteJob, circleCIJob} {
		t.Run("resolved on "+id.name, func(t *testing.T) {
			ro, err := resolveDocumented(t, &id, perCI)
			if err != nil {
				t.Fatalf("refused on %s: %v", id.name, err)
			}
			if ro.StepName != step {
				t.Errorf("%s: resolves step %q, the verification reads %q", id.name, ro.StepName, step)
			}
			for _, want := range []string{"git", "slsa"} {
				if !slices.Contains(ro.Attestations, want) {
					t.Errorf("%s: resolved attestors %v dropped %q", id.name, ro.Attestations, want)
				}
			}
		})
	}
}
