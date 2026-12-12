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

// jade:ring local

package cidiscover

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/policy/seededrules"
	"github.com/aflock-ai/rookery/attestation/source"
)

// A draft says what its gate checks, and a person signs on that text, so what
// it says must hold when the policy is run. These tests run the generated
// policy through the real verifier against evidence that is present, missing
// and wrong, and require the verdict to follow the words. Only the signer is
// replaced: the evidence is signed by one test key, and each step admits that
// key instead of the CI and agent certificates, because who may sign is not
// what these tests are about.

// evidence is an attestation with a fixed body, standing in for an attestor's
// output.
type evidence struct {
	typ  string
	body any
}

func (e evidence) Name() string                                   { return e.typ }
func (e evidence) Type() string                                   { return e.typ }
func (e evidence) RunType() attestation.RunType                   { return "test" }
func (e evidence) Attest(_ *attestation.AttestationContext) error { return nil }
func (e evidence) Schema() *jsonschema.Schema                     { return nil }
func (e evidence) MarshalJSON() ([]byte, error)                   { return json.Marshal(e.body) }

func gitEvidence() evidence { return evidence{typeGit, map[string]any{"commithash": "abc"}} }

func commandEvidence(exit int) evidence {
	return evidence{typeCommandRun, map[string]any{"cmd": []string{"make", "test"}, "exitcode": exit}}
}

func testsEvidence(total, passed, failed int) evidence {
	return evidence{typeTestResults, map[string]any{"predicate": map[string]any{
		"summary": map[string]any{"total": total, "passed": passed, "failed": failed},
	}}}
}

func sbomEvidence() evidence {
	return evidence{typeSBOM, map[string]any{"sbomname": "sbom.cdx.json"}}
}

// fakeSource returns the same signed collection for every search of a step.
type fakeSource struct {
	byStep map[string][]source.CollectionVerificationResult
}

func (f *fakeSource) Search(_ context.Context, step string, _ []string, _ []string) ([]source.CollectionVerificationResult, error) {
	return f.byStep[step], nil
}

func (f *fakeSource) SearchByPredicateType(_ context.Context, _ []string, _ []string) ([]source.StatementEnvelope, error) {
	return nil, nil
}

// verdict runs the draft's policy over the evidence of one step and says
// whether the gate passes.
func verdict(t *testing.T, p policy.Policy, step string, atts ...evidence) bool {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	id, err := v.KeyID()
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]policy.Step{}
	for n, s := range p.Steps {
		s.Functionaries = []policy.Functionary{{PublicKeyID: id}}
		steps[n] = s
	}
	p.Steps = steps
	p.Roots, p.TimestampAuthorities, p.PublicKeys = nil, nil, nil
	p.Expires = metav1.Time{Time: time.Now().Add(time.Hour)}
	collected := make([]attestation.CollectionAttestation, 0, len(atts))
	for _, a := range atts {
		collected = append(collected, attestation.CollectionAttestation{Type: a.typ, Attestation: a})
	}
	src := &fakeSource{byStep: map[string][]source.CollectionVerificationResult{
		step: {{
			Verifiers: []cryptoutil.Verifier{v},
			CollectionEnvelope: source.CollectionEnvelope{
				Collection: attestation.Collection{Name: step, Attestations: collected},
				Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
			},
		}},
	}}
	pass, _, err := p.Verify(context.Background(), policy.WithVerifiedSource(src), policy.WithSubjectDigests([]string{"sha256:abc"}))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return pass
}

func acceptedStep(t *testing.T, fixture, goal string) (policy.Policy, DraftStep) {
	t.Helper()
	o := testDraftOptions
	o.Accept = []string{goal}
	files, ok := fixtures[fixture]
	if fixture == "goonly" {
		// A Go module with a test and nothing else: no CI file, no Makefile.
		files, ok = map[string]string{"go.mod": "module example.com/lib\n", "lib_test.go": "package lib\n"}, true
	}
	if !ok {
		t.Fatalf("no fixture %s", fixture)
	}
	rep, err := Discover(writeFixture(t, files), Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := rep.Draft(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Steps) != 1 {
		t.Fatalf("want one step for goal %s, got %+v", goal, d.Steps)
	}
	return *d.Policy, d.Steps[0]
}

// The tests goal says "at least one test passed, and none failed or errored".
// The gate must fail when the test results are missing, empty or failing.
func TestAcceptedTestsGoalFailsWithoutPassingTestResults(t *testing.T) {
	p, s := acceptedStep(t, "goonly", "tests")
	for name, c := range map[string]struct {
		atts []evidence
		pass bool
	}{
		"passing results": {[]evidence{gitEvidence(), commandEvidence(0), testsEvidence(3, 3, 0)}, true},
		"the command ran, but no test results were recorded": {[]evidence{gitEvidence(), commandEvidence(0)}, false},
		"a test failed":        {[]evidence{gitEvidence(), commandEvidence(0), testsEvidence(3, 2, 1)}, false},
		"zero tests ran":       {[]evidence{gitEvidence(), commandEvidence(0), testsEvidence(0, 0, 0)}, false},
		"the command exited 1": {[]evidence{gitEvidence(), commandEvidence(1), testsEvidence(3, 3, 0)}, false},
	} {
		if got := verdict(t, p, s.Name, c.atts...); got != c.pass {
			t.Errorf("%s: the gate said %v, want %v", name, got, c.pass)
		}
	}
	// Measured: gotestsum writes junit.xml, which the test-results attestor reads;
	// a command that wrote no report would make this step unsatisfiable.
	want := "cilock run --step gap.tests -a git -a test-results -- gotestsum --junitfile junit.xml ./..."
	if s.SuggestedCommand != want {
		t.Errorf("suggested command %q, want %q", s.SuggestedCommand, want)
	}
}

// A test command that is not known to write a report the test-results
// attestor reads still requires test results: dropping the requirement would
// let a build whose target exits 0 and records no tests pass. The gate is
// unsatisfiable until the command writes a report, which fails closed in warn
// mode, and the draft names the file it needs.
func TestAcceptedTestsGoalOfAMakeTargetStillRequiresTestResults(t *testing.T) {
	p, s := acceptedStep(t, "make", "tests")
	if s.ExitCodeOnly || !slices.Contains(s.Attestors, "test-results") {
		t.Errorf("an accepted tests goal always requires test results: %+v", s)
	}
	if !strings.Contains(strings.Join(s.Rules, "\n"), "junit.xml") {
		t.Errorf("the draft must name the report the command has to write: %v", s.Rules)
	}
	if verdict(t, p, s.Name, gitEvidence(), commandEvidence(0)) {
		t.Error("a target that exits 0 and records no tests must not pass")
	}
	if !verdict(t, p, s.Name, gitEvidence(), commandEvidence(0), testsEvidence(3, 3, 0)) {
		t.Error("the step must pass once the command writes a passing report")
	}
}

// A discovered SBOM step requires an SBOM type only for a command whose whole
// argv is one of the forms that were run for real. Everything else is an
// exit-code step that says so: no flag of an arbitrary tool is parsed.
//
// Real runs (cilock 4.10.0, syft from nixpkgs, 2026-12-10, on dfw1, in a scratch
// git repo; `cilock run --step s -a git -a sbom -k k.pem -- <argv>`; the types
// are those found in the signed collection's attestations):
//
//	syft dir:. -o cyclonedx-json=sbom.cdx.json           -> https://cyclonedx.org/bom
//	syft dir:. -o cyclonedx-json=sbom.cyclonedx-json.json -> https://cyclonedx.org/bom
//	syft dir:. -o spdx-json=sbom.spdx-json.json          -> https://spdx.dev/Document
//	syft dir:. -o syft-json=sbom.syft-json.json          -> https://aflock.ai/attestations/sbom/syft-json/v0.1
func TestSBOMStepRequiresATypeOnlyForARunFormAndNothingElse(t *testing.T) {
	for name, c := range map[string]struct {
		argv []string
		want string
	}{
		"cyclonedx":      {[]string{"syft", "dir:.", "-o", "cyclonedx-json=sbom.cdx.json"}, typeSBOM},
		"cyclonedx long": {[]string{"syft", "dir:.", "-o", "cyclonedx-json=sbom.cyclonedx-json.json"}, typeSBOM},
		"spdx":           {[]string{"syft", "dir:.", "-o", "spdx-json=sbom.spdx-json.json"}, typeSBOMSPDX},
		"syft-json":      {[]string{"syft", "dir:.", "-o", "syft-json=sbom.syft-json.json"}, typeSBOMSyft},
	} {
		p := &policy.Policy{Steps: map[string]policy.Step{}}
		d := &Draft{}
		ds := DraftStep{Name: "s", Argv: c.argv, Attestors: []string{attCommandRun, "sbom"}}
		if err := addStep(p, d, ds, "s", nil); err != nil {
			t.Fatal(err)
		}
		if !verdict(t, *p, "s", gitEvidence(), commandEvidence(0), evidence{c.want, map[string]any{}}) {
			t.Errorf("%s: the SBOM of its own type must satisfy the step", name)
		}
		for _, other := range []string{typeSBOM, typeSBOMSPDX, typeSBOMSyft} {
			if other != c.want && verdict(t, *p, "s", gitEvidence(), commandEvidence(0), evidence{other, map[string]any{}}) {
				t.Errorf("%s: %s must not satisfy a step that wrote %s", name, other, c.want)
			}
		}
		if verdict(t, *p, "s", gitEvidence(), commandEvidence(0)) {
			t.Errorf("%s: a zero exit with no SBOM must not pass", name)
		}
		if d.Steps[0].ExitCodeOnly {
			t.Errorf("%s: a recognised SBOM form is not an exit-code step", name)
		}
	}
	// Every other command: an exit-code step that says the format is not
	// recognised, with no SBOM attestor and no -a flags. These include each
	// command that broke an earlier parser.
	for name, argv := range map[string][]string{
		"a format first, a file second": {"syft", "dir:.", "-o", "spdx-json", "-o", "cyclonedx-json=sbom.cdx.json"},
		"two files":                     {"syft", "dir:.", "-o", "spdx-json=a.json", "-o", "cyclonedx-json=b.json"},
		"stdout only":                   {"syft", "dir:.", "-o", "spdx-json"},
		"table":                         {"syft", "dir:.", "-o", "table"},
		"no flags":                      {"syft", "dir:."},
		"another path":                  {"syft", ".", "-o", "cyclonedx-json=sbom.cdx.json"},
		"another file name":             {"syft", "dir:.", "-o", "cyclonedx-json=out/bom.json"},
		"an extra flag":                 {"syft", "dir:.", "-o", "cyclonedx-json=sbom.cdx.json", "--exclude", "x"},
		"output flag spelled long":      {"syft", "dir:.", "--output", "cyclonedx-json=sbom.cdx.json"},
		"equals form":                   {"syft", "dir:.", "--output=cyclonedx-json=sbom.cdx.json"},
		"another tool":                  {"trivy", "fs", "--format", "cyclonedx", "--output", "sbom.json", "."},
		"a word that joins to the form": {"syft", "dir:. -o cyclonedx-json=sbom.cdx.json"},
		"upper case":                    {"syft", "dir:.", "-o", "CycloneDX-JSON=sbom.cdx.json"},
		"empty":                         nil,
	} {
		p := &policy.Policy{Steps: map[string]policy.Step{}}
		d := &Draft{}
		ds := DraftStep{Name: "s", Argv: argv, Attestors: []string{attCommandRun, "sbom"}}
		if err := addStep(p, d, ds, "s", nil); err != nil {
			t.Fatal(err)
		}
		s := d.Steps[0]
		if !s.ExitCodeOnly || slices.Contains(s.Attestors, "sbom") || strings.Contains(s.SuggestedCommand, "-a ") {
			t.Errorf("%s: an unrecognised SBOM command must be an exit-code step with no SBOM attestor: %+v", name, s)
		}
		if !strings.Contains(strings.Join(s.Rules, "\n"), "SBOM format not recognised; recorded as exit-code only") {
			t.Errorf("%s: the draft must say the format is not recognised: %v", name, s.Rules)
		}
		if !verdict(t, *p, "s", gitEvidence(), commandEvidence(0)) {
			t.Errorf("%s: an exit-code step passes on exit 0", name)
		}
	}
}

// The command a step suggests records exactly the evidence its policy requires,
// whatever the tool registry listed: an attestor name that is not one cilock
// has (a tool's own name) or an SBOM the policy does not ask for must not be
// in the -a list, and one the policy asks for must be.
func TestSuggestedCommandAgreesWithTheRequiredEvidence(t *testing.T) {
	for name, c := range map[string]struct {
		attestors []string
		argv      []string
		want      string
	}{
		"unknown sbom format": {[]string{attCommandRun, "sbom"}, []string{"syft", "dir:."}, "cilock run --step s -- syft dir:."},
		"known sbom format":   {[]string{attCommandRun, "sbom"}, []string{"syft", "dir:.", "-o", "cyclonedx-json=sbom.cdx.json"}, "cilock run --step s -a git -a sbom -- syft dir:. -o cyclonedx-json=sbom.cdx.json"},
		"a tool name":         {[]string{attCommandRun, "syft"}, []string{"syft", "dir:."}, "cilock run --step s -- syft dir:."},
		"test results":        {[]string{attCommandRun, "test-results"}, []string{"gotestsum"}, "cilock run --step s -a git -a test-results -- gotestsum"},
	} {
		p := &policy.Policy{Steps: map[string]policy.Step{}}
		d := &Draft{}
		if err := addStep(p, d, DraftStep{Name: "s", Argv: c.argv, Attestors: c.attestors}, "s", nil); err != nil {
			t.Fatal(err)
		}
		if got := d.Steps[0].SuggestedCommand; got != c.want {
			t.Errorf("%s: suggested %q, want %q", name, got, c.want)
		}
	}
}

// The SBOM goal is not covered by a command that exited 0: the gate must fail
// unless an SBOM was recorded, and the draft must not describe the step as an
// exit-code check.
func TestAcceptedSBOMGoalFailsWithoutAnSBOM(t *testing.T) {
	p, s := acceptedStep(t, "make", "sbom")
	if got := verdict(t, p, s.Name, gitEvidence(), commandEvidence(0), sbomEvidence()); !got {
		t.Error("the gate must pass when the command succeeded and an SBOM was recorded")
	}
	if got := verdict(t, p, s.Name, gitEvidence(), commandEvidence(0)); got {
		t.Error("the gate passed a step with no SBOM: a zero exit does not mean sbom.cdx.json exists")
	}
	if s.ExitCodeOnly || !strings.Contains(strings.Join(s.Rules, "\n"), typeSBOM) {
		t.Errorf("the draft must say the step requires an SBOM, not only an exit code: %+v", s.Rules)
	}
	if !strings.Contains(s.SuggestedCommand, "-a sbom") {
		t.Errorf("the suggested command must record the SBOM the gate requires: %q", s.SuggestedCommand)
	}
}

// A discovered step asserts no outcome. The tool registry says what a tool CAN
// emit (test-results for gotestsum, sarif for gosec), but whether a command
// writes the report depends on flags, a config file and the environment, which
// discovery does not read. Requiring a report the command never writes makes
// the gate unsatisfiable, and each table of spellings that was tried was wrong
// for some command. So a discovered step is an exit-code step that says so, for
// every command, and the steps discovery writes itself keep their evidence
// (TestAccepted* above). Decided 20.
//
// Measured when the table was tried (cilock 4.10.0, scratch repos on dfw1,
// 2026-12-11): bare `gotestsum ./...`, bare `pytest`, bare `gosec ./...` record no
// evidence; `gotestsum --junitfile junit.xml`, `pytest --junitxml=report.xml`,
// `gosec -fmt sarif -out results.sarif` and `golangci-lint run
// --output.sarif.path=results.sarif` do. Those are the commands a person can ask
// for as an accepted goal, where discovery writes the command.
func TestDiscoveredStepAssertsNoOutcomeWhateverTheRegistrySays(t *testing.T) {
	for name, argv := range map[string][]string{
		"bare gotestsum":           {"gotestsum", "./..."},
		"gotestsum with a report":  {"gotestsum", "--junitfile", "junit.xml", "./..."},
		"pytest with a report":     {"pytest", "--junitxml=report.xml"},
		"gosec with sarif":         {"gosec", "-fmt", "sarif", "-out", "results.sarif", "./..."},
		"golangci with sarif path": {"golangci-lint", "run", "--output.sarif.path=results.sarif", "./..."},
		"golangci with a config":   {"golangci-lint", "run", "--issues-exit-code=0"},
		"go test":                  {"go", "test", "./..."},
		"a shell string":           {"sh", "-c", "gotestsum --junitfile junit.xml ./..."},
		"empty":                    nil,
	} {
		for _, att := range []string{"test-results", "sarif"} {
			p := &policy.Policy{Steps: map[string]policy.Step{}}
			d := &Draft{}
			ds := DraftStep{Name: "s", Origin: OriginCI, Argv: argv, Attestors: []string{attCommandRun, att}}
			if err := addStep(p, d, ds, "s", nil); err != nil {
				t.Fatal(err)
			}
			s := d.Steps[0]
			if slices.Contains(s.Attestors, att) || strings.Contains(s.SuggestedCommand, "-a ") {
				t.Errorf("%s: a discovered step must not require %s: %+v", name, att, s)
			}
			if !s.ExitCodeOnly {
				t.Errorf("%s: must read as an exit-code step", name)
			}
			rules := strings.Join(s.Rules, "\n")
			if !strings.Contains(rules, att+" evidence is not required: discovery cannot tell what this command writes; recorded as exit-code only") {
				t.Errorf("%s: the draft must say why no %s is required: %v", name, att, s.Rules)
			}
			if !verdict(t, *p, "s", gitEvidence(), commandEvidence(0)) {
				t.Errorf("%s: a step that requires nothing beyond the command passes on exit 0", name)
			}
			if verdict(t, *p, "s", gitEvidence(), commandEvidence(1)) {
				t.Errorf("%s: a non-zero exit must fail", name)
			}
		}
	}
	// End to end: every step the actions fixture discovers is an exit-code step.
	_, d := draftOf(t, "actions", testDraftOptions)
	for _, ds := range d.Steps {
		if !ds.ExitCodeOnly {
			t.Errorf("discovered step %s asserts an outcome: %+v", ds.Name, ds)
		}
	}
}

// A step that requires other evidence and has an unrecognised SBOM command says
// that only the SBOM part is exit-code only. Discovered steps no longer carry
// report evidence, so the mixed step is built here as an accepted-goal step is.
func TestUnrecognisedSBOMInAMixedStepSaysOnlyTheSBOMPartIsExitCodeOnly(t *testing.T) {
	p := &policy.Policy{Steps: map[string]policy.Step{}}
	d := &Draft{}
	ds := DraftStep{Name: "s", Origin: OriginGap, Argv: []string{"gosec", "-fmt", "sarif", "-out", "results.sarif", "./..."},
		Attestors: []string{attCommandRun, "sarif", "sbom"}}
	if err := addStep(p, d, ds, "s", nil); err != nil {
		t.Fatal(err)
	}
	s := d.Steps[0]
	rules := strings.Join(s.Rules, "\n")
	if s.ExitCodeOnly || !slices.Contains(s.Attestors, "sarif") {
		t.Errorf("the step requires a scanner result, so it is not exit-code only as a whole: %+v", s)
	}
	if !strings.Contains(rules, "SBOM format not recognised; recorded as exit-code only for the SBOM part") {
		t.Errorf("the SBOM part must be described as exit-code only for that part: %v", s.Rules)
	}
}

// The public option, not the internal field, is what makes a discovered step
// pin its command: a draft made with PinCommands pins every discovered step's
// argv, and one made without it pins none.
func TestPinCommandsOptionPinsDiscoveredSteps(t *testing.T) {
	checkPins := func(o DraftOptions, want int) []string {
		t.Helper()
		_, d := draftOf(t, "actions", o)
		require.NotEmpty(t, d.Steps)
		require.Len(t, d.Policy.Steps, len(d.Steps))
		names := make([]string, 0, len(d.Steps))
		for _, ds := range d.Steps {
			names = append(names, ds.Name)
			require.Contains(t, d.Policy.Steps, ds.Name)
			pins := 0
			for _, a := range d.Policy.Steps[ds.Name].Attestations {
				for _, r := range a.RegoPolicies {
					if r.Name == seededrules.RuleCommandPin {
						assert.Equal(t, typeCommandRun, a.Type, "pin on %s", ds.Name)
						pins++
					}
				}
			}
			assert.Equal(t, want, pins, "command pins on %s", ds.Name)
		}
		return names
	}
	unpinned := checkPins(testDraftOptions, 0)
	o := testDraftOptions
	o.PinCommands = true
	assert.ElementsMatch(t, unpinned, checkPins(o, 1))
}
