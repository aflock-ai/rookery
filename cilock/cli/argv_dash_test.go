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

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// TestMisplacedCilockFlags_EveryLongFlagOfRunAndPlan is quantified over the
// flag sets themselves, not a hand list: every long flag registered on
// `cilock run` and `cilock plan`, placed right after `--`, is reported, and
// the same token after the wrapped command's first word is not (#6034 PR 3).
func TestMisplacedCilockFlags_EveryLongFlagOfRunAndPlan(t *testing.T) {
	for _, c := range []*cobra.Command{RunCmd(), PlanCmd()} {
		n := 0
		c.Flags().VisitAll(func(f *pflag.Flag) {
			n++
			tok := "--" + f.Name
			if got, _, _ := misplacedCilockFlags(c.Flags(), []string{tok, "x", "go", "build"}); len(got) != 1 || got[0] != tok {
				t.Errorf("%s: %s at the head of the wrapped argv reported %v, want [%s]", c.Name(), tok, got, tok)
			}
			if got, _, _ := misplacedCilockFlags(c.Flags(), []string{tok + "=x", "go", "build"}); len(got) != 1 || got[0] != tok {
				t.Errorf("%s: %s=x at the head of the wrapped argv reported %v, want [%s]", c.Name(), tok, got, tok)
			}
			if got, _, _ := misplacedCilockFlags(c.Flags(), []string{"go", tok, "build"}); len(got) != 0 {
				t.Errorf("%s: %s after the wrapped command's first word was reported as %v; it belongs to the wrapped tool", c.Name(), tok, got)
			}
		})
		if n == 0 {
			t.Fatalf("%s registers no flags; the quantified check checked nothing", c.Name())
		}
	}
}

// Short flags are never matched: a wrapped tool's -v or -o is legitimate,
// and an unknown long flag is the wrapped tool's own.
func TestMisplacedCilockFlags_IgnoresShortAndUnknownFlags(t *testing.T) {
	fs := PlanCmd().Flags()
	for _, argv := range [][]string{
		{"-v", "go", "test"},
		{"--not-a-cilock-flag", "go"},
		{"go", "test", "-v"},
		{},
	} {
		if got, _, _ := misplacedCilockFlags(fs, argv); len(got) != 0 {
			t.Errorf("argv %q reported %v, want none", argv, got)
		}
	}
}

// A value-taking flag carries its value into the corrected command, and a
// boolean one does not swallow the wrapped command's first word.
func TestMisplacedCilockFlags_MovesTheValueOfAValueFlagOnly(t *testing.T) {
	fs := PlanCmd().Flags()
	_, moved, rest := misplacedCilockFlags(fs, []string{"--format", "json", "go", "build"})
	if strings.Join(moved, " ") != "--format json" || strings.Join(rest, " ") != "go build" {
		t.Errorf("moved %q rest %q, want [--format json] and [go build]", moved, rest)
	}
	// An unknown long flag between two cilock flags stays in the wrapped argv.
	_, moved, rest = misplacedCilockFlags(fs, []string{"--format", "json", "--color", "--verbose", "go"})
	if strings.Join(moved, " ") != "--format json --verbose" || strings.Join(rest, " ") != "--color go" {
		t.Errorf("moved %q rest %q, want [--format json --verbose] and [--color go]", moved, rest)
	}
	_, moved, _ = misplacedCilockFlags(fs, []string{"--verbose", "go", "build"})
	if strings.Join(moved, " ") != "--verbose" {
		t.Errorf("moved %q, want [--verbose]: a boolean flag takes no value", moved)
	}
}

// End to end through `cilock plan`: the warning lands on stderr with the
// corrected command, stdout stays the plan, and the command still succeeds.
func TestPlan_WarnsWhenACilockFlagFollowsTheDash(t *testing.T) {
	cmd := PlanCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetArgs([]string{"--", "--format", "json", "go", "build", "./..."})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("plan must still run: %v\nstderr:\n%s", err, stderr.String())
	}
	want := "warning: --format after -- is passed to the wrapped command, not to cilock. Put cilock flags before --:\n  plan ... --format json -- go build ./..."
	if !strings.Contains(stderr.String(), want) {
		t.Fatalf("stderr does not carry the warning and corrected command\nwant: %q\nstderr:\n%s", want, stderr.String())
	}
	if strings.Contains(stdout.String(), "warning:") {
		t.Fatalf("the warning leaked onto stdout:\n%s", stdout.String())
	}

	stderr.Reset()
	cmd = PlanCmd()
	cmd.SetArgs([]string{"--", "go", "test", "--format", "json"})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("plan: %v", err)
	}
	if strings.Contains(stderr.String(), "warning: --format") {
		t.Fatalf("a flag after the wrapped command's first word was reported:\n%s", stderr.String())
	}
}
