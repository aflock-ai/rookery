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
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/invopop/jsonschema"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policy/seededrules"
)

var testDraftOptions = DraftOptions{
	Repo:        RepoRef{Host: "github.com", Path: "acme/widget"},
	TrustDomain: "Judge.Example",
	TenantID:    "0b1f6a52-9c53-4f6e-8a35-1f0f6f2f3b11",
}

func draftOf(t *testing.T, fixture string, o DraftOptions) (*Report, *Draft) {
	t.Helper()
	rep, err := Discover(writeFixture(t, fixtures[fixture]), Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := rep.Draft(o)
	if err != nil {
		t.Fatal(err)
	}
	return rep, d
}

// A draft is a policy the verifier loads, whose steps are the report's, each
// binding its evidence to the commit and asserting an outcome where the tool's
// evidence can show one.
func TestDraftIsALoadablePolicyOfOutcomeSteps(t *testing.T) {
	rep, d := draftOf(t, "actions", testDraftOptions)
	if err := d.Policy.Validate(); err != nil {
		t.Fatalf("the verifier refuses the draft: %v", err)
	}
	if len(d.Steps) == 0 {
		t.Fatal("the actions fixture transposes several commands; the draft is empty")
	}
	byName := map[string]Step{}
	for _, s := range rep.Steps {
		byName[s.Name] = s
	}
	for _, ds := range d.Steps {
		s, ok := byName[ds.Name]
		if !ok || !slices.Equal(ds.Argv, s.Argv) || ds.Dir != s.Dir || ds.Source != s.Source {
			t.Errorf("draft step %s is not the discovered step: %+v vs %+v", ds.Name, ds, s)
		}
		ps := d.Policy.Steps[ds.Name]
		types := []string{}
		for _, a := range ps.Attestations {
			types = append(types, a.Type)
			for _, r := range a.RegoPolicies {
				if strings.Contains(string(r.Module), mustJSON(t, s.Argv)) {
					t.Errorf("step %s: argv %v is pinned though the person did not ask", ds.Name, s.Argv)
				}
				if r.Checks[r.Name] == "" {
					t.Errorf("step %s rule %s carries no plain-language statement", ds.Name, r.Name)
				}
			}
		}
		if len(types) < 2 || types[0] != typeGit || types[1] != typeCommandRun {
			t.Fatalf("step %s: evidence must be bound to the commit (git) and carry command-run first, got %v", ds.Name, types)
		}
		// The registry lists what a tool can emit, not what this command writes: a
		// discovered step asserts no outcome (Decided 20), whatever the registry says.
		wantOutcome := false
		if wantOutcome == ds.ExitCodeOnly || (len(types) > 2) != wantOutcome {
			t.Errorf("step %s: outcome attestors %v, exit-code-only=%v, types %v", ds.Name, s.Attestors, ds.ExitCodeOnly, types)
		}
		if len(ds.Rules) == 0 || ds.SuggestedCommand == "" {
			t.Errorf("step %s says nothing of its rules or how it could run: %+v", ds.Name, ds)
		}
		if ds.ExitCodeOnly != strings.Contains(ps.Description, "only that its command exited 0") {
			t.Errorf("step %s: the description must warn exactly when only the exit code is checked: %q", ds.Name, ps.Description)
		}
		if !strings.Contains(ps.Description, s.Source) {
			t.Errorf("step %s: the description does not name its source %s", ds.Name, s.Source)
		}
	}
	// The policy survives the bytes the platform hydrates and a person signs.
	b, err := json.Marshal(d.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var back policy.Policy
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("the draft does not decode: %v", err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("the decoded draft is refused: %v", err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A step that needs an input only CI has, or one discovery could not place,
// is admitted to CI alone; every other step admits CI and an enrolled agent.
// An action step is not in the draft and is named as left out.
func TestDraftFunctionariesFollowTheStepsInputs(t *testing.T) {
	rep, d := draftOf(t, "actions", testDraftOptions)
	var sawCI, sawBoth bool
	for _, s := range rep.Steps {
		if s.Uses != "" {
			continue
		}
		ps, ok := d.Policy.Steps[s.Name]
		if !ok {
			t.Fatalf("%s is not in the draft", s.Name)
		}
		var uris []string
		for _, f := range ps.Functionaries {
			uris = append(uris, f.CertConstraint.URIs...)
		}
		agents := 0
		for _, u := range uris {
			if strings.HasPrefix(u, "spiffe://judge.example/tenant/"+testDraftOptions.TenantID+"/agent/") {
				agents++
			}
		}
		switch s.Functionary {
		case FunctionaryCI:
			sawCI = true
			if agents != 0 || len(ps.Functionaries) != 1 {
				t.Errorf("%s needs CI only but admits %v", s.Name, uris)
			}
		default:
			sawBoth = true
			if agents != 1 || len(ps.Functionaries) != 2 {
				t.Errorf("%s admits CI or an agent but lists %v", s.Name, uris)
			}
		}
		last := ps.Functionaries[len(ps.Functionaries)-1].CertConstraint
		if want := "https://github.com/acme/widget/.github/workflows/ci.yaml@refs/*"; last.URIs[0] != want || last.Extensions.Issuer != githubIssuer {
			t.Errorf("%s: CI identity %v issuer %q, want %s", s.Name, last.URIs, last.Extensions.Issuer, want)
		}
	}
	if !sawCI || !sawBoth {
		t.Errorf("the fixture should exercise both kinds (ci-only %v, ci-or-agent %v)", sawCI, sawBoth)
	}
	if len(d.Omitted) == 0 {
		t.Error("the unknown and the known action are not wrappable and must be named as left out")
	}
	for _, o := range d.Omitted {
		if o.Source == "" || o.Reason == "" {
			t.Errorf("an omission must say where and why: %+v", o)
		}
	}
}

// A step whose CI cannot be named (the repository is somewhere else) and that
// needs CI-only inputs is left out with the reason, never admitted to agents.
func TestDraftNeverWidensACIOnlyStepToAgents(t *testing.T) {
	o := testDraftOptions
	o.Repo = RepoRef{Host: "gitlab.com", Path: "acme/widget"}
	rep, d := draftOf(t, "actions", o)
	for _, s := range rep.Steps {
		if s.Functionary != FunctionaryCI || s.Uses != "" {
			continue
		}
		if _, in := d.Policy.Steps[s.Name]; in {
			t.Errorf("CI-only step %s is in a draft for a repository CI cannot sign for", s.Name)
		}
		found := false
		for _, om := range d.Omitted {
			found = found || om.Name == s.Name
		}
		if !found {
			t.Errorf("CI-only step %s was dropped without being named", s.Name)
		}
	}
}

func TestDraftGitLabIdentity(t *testing.T) {
	o := testDraftOptions
	o.Repo = RepoRef{Host: "gitlab.example.com", Path: "group/sub/app"}
	_, d := draftOf(t, "glci", o)
	if len(d.Steps) == 0 {
		t.Fatal("empty draft")
	}
	for _, ds := range d.Steps {
		cc := d.Policy.Steps[ds.Name].Functionaries
		ci := cc[len(cc)-1].CertConstraint
		if want := "https://gitlab.example.com/group/sub/app//.gitlab-ci.yml@refs/*"; ci.URIs[0] != want || ci.Extensions.Issuer != "https://gitlab.example.com" {
			t.Errorf("%s: %v issuer %q", ds.Name, ci.URIs, ci.Extensions.Issuer)
		}
	}
}

// An accepted goal adds one Warn step that runs the recommendation, with the
// agent as its signer. Nothing is added unasked.
func TestDraftAcceptedGoalsAddOneStepEach(t *testing.T) {
	_, none := draftOf(t, "make", testDraftOptions)
	if len(none.Steps) != 0 {
		t.Fatalf("a repository with no CI and no accepted goal drafts %d steps", len(none.Steps))
	}
	o := testDraftOptions
	o.Accept = []string{"tests", "secrets"}
	_, d := draftOf(t, "make", o)
	if len(d.Steps) != 1 {
		t.Fatalf("want the tests step only (secrets is baseline), got %+v", d.Steps)
	}
	s := d.Steps[0]
	if s.Name != "gap.tests" || !slices.Equal(s.Argv, []string{"make", "test"}) || s.Source != "Makefile:5" || s.Origin != OriginGap || s.Mode != ModeWarn {
		t.Errorf("unexpected gap step %+v", s)
	}
	if s.SuggestedCommand != "cilock run --step gap.tests -a git -a test-results -- make test" {
		t.Errorf("run line %q", s.SuggestedCommand)
	}
	if len(d.Policy.Steps["gap.tests"].Functionaries) != 1 {
		t.Error("a gap step admits the enrolled agent only; there is no CI step to sign it")
	}
	if len(d.Omitted) != 1 || !strings.Contains(d.Omitted[0].Source, "secrets") {
		t.Errorf("accepting a covered goal must be reported as adding nothing: %+v", d.Omitted)
	}
	o.Accept = []string{"coverage"}
	rep, _ := draftOf(t, "make", testDraftOptions)
	if _, err := rep.Draft(o); err == nil {
		t.Error("a goal that is not an onboarding goal must be refused")
	}
}

func TestDraftNeedsTheSigners(t *testing.T) {
	rep, _ := draftOf(t, "make", testDraftOptions)
	for _, o := range []DraftOptions{{}, {TrustDomain: "x"}, {TenantID: "y"}} {
		if _, err := rep.Draft(o); err == nil {
			t.Errorf("a draft with options %+v names no signer and must be refused", o)
		}
	}
}

func TestParseRepo(t *testing.T) {
	good := map[string]RepoRef{
		"acme/widget":                        {"github.com", "acme/widget"},
		"https://github.com/acme/widget.git": {"github.com", "acme/widget"},
		"GitLab.com/group/sub/app":           {"gitlab.com", "group/sub/app"},
		"https://gitlab.example.com/g/p/":    {"gitlab.example.com", "g/p"},
		"github.com/acme/wid.get-1_x":        {"github.com", "acme/wid.get-1_x"},
	}
	for in, want := range good {
		if got, err := ParseRepo(in); err != nil || got != want {
			t.Errorf("ParseRepo(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	// A path lands in a certificate constraint that reads * ? { [ as patterns.
	for _, in := range []string{"", "acme", "acme/*", "acme/wid{get}", "acme/w[i]dget", "a/../b", "github.com/a/b/c", "http://", "ac me/widget", "gitlab.com/g/p?x=1"} {
		if got, err := ParseRepo(in); err == nil {
			t.Errorf("ParseRepo(%q) = %+v, want an error", in, got)
		}
	}
}

// What each rule accepts and refuses, evaluated by the engine the verifier
// uses. The exit rule alone accepts `true`: that is the weakness the outcome
// rules and the optional pin exist for, so it is asserted, not hidden.
func TestDraftRulesAcceptAndRefuseWhatTheySay(t *testing.T) {
	// A discovered `go test ./...` writes no report, so it is an exit-code step
	// (see TestDiscoveredStepRequiresReportEvidenceOnlyForARunForm); the rules of
	// an outcome step are exercised on a command that does write one.
	mk := func(pin bool) (*policy.Policy, DraftStep) {
		p := &policy.Policy{Steps: map[string]policy.Step{}}
		d := &Draft{}
		in := DraftStep{Name: "t", Origin: OriginGap, Argv: []string{"gotestsum", "--junitfile", "junit.xml", "./..."},
			Attestors: []string{attCommandRun, "test-results"}, pin: pin}
		if err := addStep(p, d, in, "t", nil); err != nil {
			t.Fatal(err)
		}
		return p, d.Steps[0]
	}
	pol, ds := mk(false)
	by := map[string][]policy.RegoPolicy{}
	for _, a := range pol.Steps[ds.Name].Attestations {
		by[a.Type] = a.RegoPolicies
	}
	runCmd := func(cmd []string, exit int) error {
		return policy.EvaluateRegoPolicy(fakeCommandRun{Cmd: cmd, ExitCode: exit}, by[typeCommandRun])
	}
	if err := runCmd(ds.Argv, 0); err != nil {
		t.Errorf("the command that exited 0 is refused: %v", err)
	}
	if err := runCmd(ds.Argv, 1); err == nil {
		t.Error("a command that exited 1 was accepted")
	}
	if err := runCmd([]string{"true"}, 0); err != nil {
		t.Errorf("the exit rule alone must accept any command that exits 0 (it is only a second rule): %v", err)
	}
	results := func(passed, failed, errs int) error {
		return policy.EvaluateRegoPolicy(fakeOutcome{typ: typeTestResults, Predicate: map[string]any{"summary": map[string]int{"total": passed + failed + errs, "passed": passed, "failed": failed, "errors": errs}}}, by[typeTestResults])
	}
	if err := results(12, 0, 0); err != nil {
		t.Errorf("a green suite is refused: %v", err)
	}
	for name, err := range map[string]error{"a failing test": results(11, 1, 0), "an erroring test": results(11, 0, 1), "no test at all": results(0, 0, 0)} {
		if err == nil {
			t.Errorf("%s was accepted by tests-pass", name)
		}
	}
	// The person asks for a pin: now `true` and any changed argv are refused.
	pinned, _ := mk(true)
	var pinRules []policy.RegoPolicy
	for _, a := range pinned.Steps[ds.Name].Attestations {
		if a.Type == typeCommandRun {
			pinRules = a.RegoPolicies
		}
	}
	for name, c := range map[string]struct {
		cmd  []string
		exit int
	}{
		"failed":    {ds.Argv, 1},
		"true":      {[]string{"true"}, 0},
		"prefix":    {ds.Argv[:len(ds.Argv)-1], 0},
		"extra arg": {append(slices.Clone(ds.Argv), "-run", "X"), 0},
	} {
		if err := policy.EvaluateRegoPolicy(fakeCommandRun{Cmd: c.cmd, ExitCode: c.exit}, pinRules); err == nil {
			t.Errorf("pinned: %s: %v exit %d must be refused", name, c.cmd, c.exit)
		}
	}
	if err := policy.EvaluateRegoPolicy(fakeCommandRun{Cmd: ds.Argv, ExitCode: 0}, pinRules); err != nil {
		t.Errorf("pinned: the pinned command that exited 0 is refused: %v", err)
	}
}

// fakeOutcome is a test-results or sarif attestation as the rules read it.
type fakeOutcome struct {
	typ       string
	Predicate map[string]any `json:"predicate"`
}

func (f fakeOutcome) Name() string                               { return "outcome" }
func (f fakeOutcome) Type() string                               { return f.typ }
func (fakeOutcome) RunType() attestation.RunType                 { return attestation.ExecuteRunType }
func (fakeOutcome) Attest(*attestation.AttestationContext) error { return nil }
func (fakeOutcome) Schema() *jsonschema.Schema                   { return nil }

type fakeCommandRun struct {
	Cmd      []string `json:"cmd"`
	ExitCode int      `json:"exitcode"`
}

func (fakeCommandRun) Name() string                                 { return "command-run" }
func (fakeCommandRun) Type() string                                 { return typeCommandRun }
func (fakeCommandRun) RunType() attestation.RunType                 { return attestation.ExecuteRunType }
func (fakeCommandRun) Attest(*attestation.AttestationContext) error { return nil }
func (fakeCommandRun) Schema() *jsonschema.Schema                   { return nil }

// A command is pinned only when the person asked, for an accepted goal as for
// a discovered check (the outcome an accepted goal asserts is tested in
// outcome_test.go against the real verifier).
func TestDraftAcceptedGoalPinsOnlyWhenAsked(t *testing.T) {
	o := testDraftOptions
	o.Accept = []string{"tests"}
	_, d := draftOf(t, "make", o)
	if len(d.Steps) != 1 {
		t.Fatalf("want one step, got %+v", d.Steps)
	}
	hasPin := func(d *Draft) bool {
		for _, a := range d.Policy.Steps[d.Steps[0].Name].Attestations {
			for _, r := range a.RegoPolicies {
				if r.Name == seededrules.RuleCommandPin {
					return true
				}
			}
		}
		return false
	}
	if hasPin(d) {
		t.Error("a gap step pins its command only when asked (Decided 16)")
	}
	o.PinCommands = true
	_, pinned := draftOf(t, "make", o)
	if !hasPin(pinned) {
		t.Error("PinCommands must pin the accepted goal's command too")
	}
}
