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

package detection

import (
	"strings"
	"testing"
)

// sampleDockerYAML mirrors what plugins/attestors/docker/detector.yaml
// will eventually ship in M2. Used here to validate the schema and
// matcher against a realistic input.
const sampleDockerYAML = `
apiVersion: cilock.detection/v0.1
name: docker
description: "Captures docker build provenance and image materials."
pre:
  match:
    any_of:
      - argv_prefix: ["docker", "build"]
      - argv_prefix: ["docker", "buildx", "build"]
      - argv_prefix: ["buildah", "build"]
  warn_unless:
    argv_contains: "--provenance=true"
  warnings:
    - code: DOCKER_NO_PROVENANCE
      severity: warn
      message: "docker build invoked without --provenance=true"
      summary: "Captured attestation will lack SLSA build provenance."
      suggested_fix:
        insert_arg:
          value: "--provenance=true"
          after_subcommand: ["build"]
      doc_anchor: docker#provenance
      llm_hint: "User must add --provenance=true to docker build for SLSA build provenance."
post:
  match:
    any_of:
      - exec_observed:
          argv_prefix: ["docker", "build"]
      - product_glob: ["*.tar"]
llm_hints:
  on_match: "Docker build captured."
  on_warn: "User ran docker build without --provenance=true. Re-run with the suggested_command from the warning."
`

const sampleGitYAML = `
apiVersion: cilock.detection/v0.1
name: git
description: "Captures git repository state."
pre:
  match:
    file_exists: ".git/HEAD"
`

func TestParseSampleDocker(t *testing.T) {
	d, err := ParseDetectorYAML([]byte(sampleDockerYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if d.Name != "docker" {
		t.Errorf("name=%q", d.Name)
	}
	if d.Pre == nil || d.Post == nil {
		t.Fatalf("expected both pre and post blocks")
	}
	if len(d.Pre.Warnings) != 1 || d.Pre.Warnings[0].Code != "DOCKER_NO_PROVENANCE" {
		t.Errorf("warning code lost: %+v", d.Pre.Warnings)
	}
}

func TestParseSampleGit(t *testing.T) {
	d, err := ParseDetectorYAML([]byte(sampleGitYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if d.Pre == nil || d.Post != nil {
		t.Fatalf("expected pre-only")
	}
	if d.Pre.Match.FileExists != ".git/HEAD" {
		t.Errorf("file_exists lost: %q", d.Pre.Match.FileExists)
	}
}

func TestRejectMissingAPIVersion(t *testing.T) {
	yaml := `
name: foo
pre:
  match:
    argv_prefix: ["foo"]
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "apiVersion") {
		t.Errorf("expected apiVersion error, got %v", err)
	}
}

func TestRejectUnsupportedAPIVersion(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v9.0
name: foo
pre:
  match:
    argv_prefix: ["foo"]
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("expected unsupported version error, got %v", err)
	}
}

func TestRejectInvalidName(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: HasUpperCase
pre:
  match:
    argv_prefix: ["foo"]
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("expected name error, got %v", err)
	}
}

func TestRejectNoGate(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "pre or post") {
		t.Errorf("expected no-gate error, got %v", err)
	}
}

// An always-on attestor (material, product, command-run: cilock attaches it
// on every run) has no detection moment, so it has no gate — but it still has
// an output contract the catalog must be able to check. always_on: true is the
// honest spelling of "no gate, on purpose"; it is rejected when a gate is also
// declared (the two claims contradict) and when no contract is declared (an
// always-on detector.yaml with no contract describes nothing at all).
func TestAlwaysOnDetectorNeedsNoGateButNeedsAContract(t *testing.T) {
	const contract = `
contract:
  predicate_type: https://example.test/attestations/foo/v0.1
  run_type: material
`
	ok := `
apiVersion: cilock.detection/v0.1
name: foo
always_on: true
` + contract
	d, err := ParseDetectorYAML([]byte(ok))
	if err != nil {
		t.Fatalf("always_on with a contract and no gate should parse, got %v", err)
	}
	if !d.AlwaysOn {
		t.Fatalf("always_on not decoded: %+v", d)
	}

	withGate := `
apiVersion: cilock.detection/v0.1
name: foo
always_on: true
pre:
  match:
    argv_prefix: ["foo"]
` + contract
	if _, err := ParseDetectorYAML([]byte(withGate)); err == nil || !strings.Contains(err.Error(), "always_on") {
		t.Errorf("always_on plus a gate should be rejected as contradictory, got %v", err)
	}

	noContract := `
apiVersion: cilock.detection/v0.1
name: foo
always_on: true
`
	if _, err := ParseDetectorYAML([]byte(noContract)); err == nil || !strings.Contains(err.Error(), "contract") {
		t.Errorf("always_on without a contract should be rejected, got %v", err)
	}
}

// Both planners must skip an always-on detector under its own cause: it never
// fires (cilock attaches the attestor regardless, and firing it would re-add an
// attestor the operator disabled with --no-default-attestor), and reporting it
// as "post-gate-only" / "pre-gate-only" would name a gate that does not exist.
func TestAlwaysOnDetectorIsSkippedByBothPlansUnderItsOwnCause(t *testing.T) {
	reg := NewRegistry()
	reg.Register("foo", []byte(`
apiVersion: cilock.detection/v0.1
name: foo
always_on: true
contract:
  predicate_type: https://example.test/attestations/foo/v0.1
  run_type: material
`))
	pre := RunPrePlanWith(reg, PrePlan{Argv: []string{"anything"}})
	if len(pre.Fire) != 0 {
		t.Fatalf("an always-on detector must never fire at pre-gate, got %+v", pre.Fire)
	}
	if len(pre.Skip) != 1 || pre.Skip[0].Attestor != "foo" || pre.Skip[0].Cause != CauseAlwaysOn {
		t.Fatalf("pre-gate skip = %+v, want one skip of foo under %q", pre.Skip, CauseAlwaysOn)
	}
	post := RunPostPlanWith(reg, PostPlan{Pre: &pre})
	if len(post.Fire) != 0 {
		t.Fatalf("an always-on detector must never fire at post-gate, got %+v", post.Fire)
	}
	if len(post.Skip) != 1 || post.Skip[0].Attestor != "foo" || post.Skip[0].Cause != CauseAlwaysOn {
		t.Fatalf("post-gate skip = %+v, want one skip of foo under %q", post.Skip, CauseAlwaysOn)
	}
}

func TestRejectPostPredicateInPre(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
pre:
  match:
    product_glob: ["*.tar"]
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "not allowed in pre-gate") {
		t.Errorf("expected pre-gate guard error, got %v", err)
	}
}

func TestRejectMultiplePredicateTags(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
pre:
  match:
    argv_prefix: ["foo"]
    argv_contains: "bar"
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Errorf("expected multi-tag error, got %v", err)
	}
}

func TestRejectInvalidWarningCode(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
pre:
  match:
    argv_prefix: ["foo"]
  warnings:
    - code: bad-code
      severity: warn
      message: "x"
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "code") {
		t.Errorf("expected warning code error, got %v", err)
	}
}

func TestRejectDuplicateWarningCodes(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
pre:
  match:
    argv_prefix: ["foo"]
  warnings:
    - code: DUP_CODE
      severity: warn
      message: "x"
    - code: DUP_CODE
      severity: warn
      message: "y"
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Errorf("expected duplicate code error, got %v", err)
	}
}

func TestRejectInvalidExitCode(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
post:
  match:
    exit_code: {}
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "exit_code") {
		t.Errorf("expected exit_code error, got %v", err)
	}
}

func TestParsedExecObservedNests(t *testing.T) {
	// exec_observed wraps a pre-gate-style predicate. Nesting a
	// post-gate predicate inside should fail.
	yaml := `
apiVersion: cilock.detection/v0.1
name: foo
post:
  match:
    exec_observed:
      product_glob: ["*.tar"]
`
	_, err := ParseDetectorYAML([]byte(yaml))
	if err == nil || !strings.Contains(err.Error(), "not allowed in pre-gate") {
		t.Errorf("expected nested pre-gate guard error, got %v", err)
	}
}

func TestRunPrePlanFires(t *testing.T) {
	reg := NewRegistry()
	reg.Register("docker", []byte(sampleDockerYAML))
	reg.Register("git", []byte(sampleGitYAML))

	res := RunPrePlanWith(reg, PrePlan{
		Argv: []string{"docker", "build", "."},
		Env:  map[string]string{},
		Cwd:  t.TempDir(),
	})

	if len(res.Fire) != 1 {
		t.Fatalf("expected 1 attestor to fire, got %d (%+v)", len(res.Fire), res.Fire)
	}
	if res.Fire[0].Attestor != "docker" {
		t.Errorf("expected docker to fire, got %s", res.Fire[0].Attestor)
	}
	if len(res.Warnings) != 1 || res.Warnings[0].Code != "DOCKER_NO_PROVENANCE" {
		t.Fatalf("expected DOCKER_NO_PROVENANCE warning, got %+v", res.Warnings)
	}
	got := res.Warnings[0].SuggestedCommand
	want := []string{"docker", "build", "--provenance=true", "."}
	if !sliceEqual(got, want) {
		t.Errorf("suggested_command = %v, want %v", got, want)
	}
}

func TestRunPrePlanWarnUnlessSuppresses(t *testing.T) {
	reg := NewRegistry()
	reg.Register("docker", []byte(sampleDockerYAML))

	res := RunPrePlanWith(reg, PrePlan{
		Argv: []string{"docker", "build", "--provenance=true", "."},
		Env:  map[string]string{},
		Cwd:  t.TempDir(),
	})

	if len(res.Fire) != 1 {
		t.Fatalf("expected docker to fire, got %d", len(res.Fire))
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warn_unless should suppress the warning, got %+v", res.Warnings)
	}
}

func TestRunPostPlanFiresOnExecObserved(t *testing.T) {
	reg := NewRegistry()
	reg.Register("docker", []byte(sampleDockerYAML))

	pre := RunPrePlanWith(reg, PrePlan{
		Argv: []string{"make", "build"},
		Cwd:  t.TempDir(),
	})

	// Pre-gate didn't fire docker (argv was make, not docker). But
	// the post-gate sees docker in the trace and fires.
	post := RunPostPlanWith(reg, PostPlan{
		Pre:       &pre,
		ExecTrace: []ExecEvent{{Argv: []string{"docker", "build", "-t", "x", "."}}},
		TraceMode: TraceLight,
	})

	if len(post.Fire) != 1 || post.Fire[0].Attestor != "docker" {
		t.Fatalf("expected docker to fire post-gate, got %+v", post.Fire)
	}
}

func TestRunPostPlanTraceUnavailable(t *testing.T) {
	reg := NewRegistry()
	reg.Register("docker", []byte(sampleDockerYAML))

	post := RunPostPlanWith(reg, PostPlan{
		Pre:       &PlanResult{Inputs: InputSnapshot{Argv: []string{"make"}}},
		ExecTrace: nil,
		TraceMode: TraceUnsupported,
	})

	// docker post-gate has any_of[exec_observed, product_glob]. The
	// exec_observed is trace-unavailable; product_glob is no-match
	// (no products). any_of yields trace-unavailable.
	if len(post.Skip) == 0 {
		t.Fatalf("expected at least one skip, got %+v", post.Skip)
	}
	foundUnavailable := false
	for _, s := range post.Skip {
		if s.Attestor == "docker" && s.Cause == "trace-unavailable" {
			foundUnavailable = true
			break
		}
	}
	if !foundUnavailable {
		t.Errorf("expected docker skipped as trace-unavailable, got %+v", post.Skip)
	}
}

func TestRegistryLazyParseError(t *testing.T) {
	reg := NewRegistry()
	reg.Register("bogus", []byte("not: valid: yaml: ::"))
	_, ok, err := reg.Lookup("bogus")
	if !ok {
		t.Fatalf("expected ok=true for registered plugin")
	}
	if err == nil {
		t.Errorf("expected parse error for malformed YAML")
	}
	// Second lookup returns same error from cache; no re-parse.
	_, _, err2 := reg.Lookup("bogus")
	if err == nil || err2 == nil || err.Error() != err2.Error() {
		t.Errorf("expected cached parse error, got %v vs %v", err, err2)
	}
}

func TestRegistryNameMismatch(t *testing.T) {
	yaml := `
apiVersion: cilock.detection/v0.1
name: alpha
pre:
  match:
    argv_prefix: ["alpha"]
`
	reg := NewRegistry()
	reg.Register("beta", []byte(yaml))
	_, _, err := reg.Lookup("beta")
	if err == nil || !strings.Contains(err.Error(), "does not match registration") {
		t.Errorf("expected name-mismatch error, got %v", err)
	}
}

// TestEmbeddedCatalogParses round-trips every YAML in
// attestation/detection/catalog/. A failure here means the script that
// generates them produced something the parser rejects — re-run
// scripts/gen-detection-catalog.py after fixing.
func TestEmbeddedCatalogParses(t *testing.T) {
	// The default registry has init()-loaded the catalog already.
	parsed, failures := Default().LookupAll()
	if len(failures) > 0 {
		for n, e := range failures {
			t.Errorf("catalog entry %q failed to parse: %v", n, e)
		}
	}
	// Sanity: catalog has many entries; assert >40 to catch a regression
	// that empties the embed dir.
	if len(parsed) < 40 {
		t.Fatalf("expected >=40 catalog entries to be registered, got %d", len(parsed))
	}
	// Spot-check a known entry survived end-to-end.
	syft, ok := parsed["syft"]
	if !ok {
		t.Fatalf("expected syft in catalog, names=%v", Default().Names())
	}
	if !syft.DetectionOnly {
		t.Errorf("syft should be detection_only=true")
	}
	if len(syft.EmitsFormats) != 1 || syft.EmitsFormats[0] != "sbom" {
		t.Errorf("syft emits_formats=%v, want [sbom]", syft.EmitsFormats)
	}
}

// TestTestsslCatalogEntry pins testssl's emits_formats=[]: testssl.sh writes
// its own JSON, not SARIF, so the sarif attestor refuses it ("not a SARIF
// log"). Declaring sarif made an auto-detected testssl.sh run add an attestor
// that fails the run.
func TestTestsslCatalogEntry(t *testing.T) {
	parsed, failures := Default().LookupAll()
	if e, bad := failures["testssl"]; bad {
		t.Fatalf("testssl catalog entry failed to parse: %v", e)
	}
	d, ok := parsed["testssl"]
	if !ok {
		t.Fatalf("expected testssl in catalog, names=%v", Default().Names())
	}
	if len(d.EmitsFormats) != 0 {
		t.Errorf("testssl emits_formats=%v, want [] (testssl JSON is not SARIF; the sarif attestor refuses it)", d.EmitsFormats)
	}
}

// TestZarfCatalogEntry pins the zarf detection-only entry: it must be
// registered + parse, carry primary_category=build with emits_formats=[] (zarf
// SBOMs are syft-json, which the sbom attestor does not ingest), and its matcher
// must fire on `zarf package create .`.
func TestZarfCatalogEntry(t *testing.T) {
	parsed, failures := Default().LookupAll()
	if e, bad := failures["zarf"]; bad {
		t.Fatalf("zarf catalog entry failed to parse: %v", e)
	}
	z, ok := parsed["zarf"]
	if !ok {
		t.Fatalf("expected zarf in catalog, names=%v", Default().Names())
	}
	if !z.DetectionOnly {
		t.Errorf("zarf should be detection_only=true")
	}
	if z.PrimaryCategory != CategoryBuild {
		t.Errorf("zarf primary_category=%q, want %q", z.PrimaryCategory, CategoryBuild)
	}
	if len(z.EmitsFormats) != 0 {
		t.Errorf("zarf emits_formats=%v, want [] (zarf SBOMs are syft-json, not ingested by the sbom attestor)", z.EmitsFormats)
	}

	// Matcher-level: `zarf package create .` must fire the zarf detector.
	res := RunPrePlanWith(Default(), PrePlan{
		Argv: []string{"zarf", "package", "create", "."},
		Env:  map[string]string{},
		Cwd:  t.TempDir(),
	})
	fired := false
	for _, f := range res.Fire {
		if f.Attestor == "zarf" {
			fired = true
			break
		}
	}
	if !fired {
		t.Fatalf("expected zarf detector to fire for `zarf package create .`, fired=%+v", res.Fire)
	}
}

func sliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// hintedDetectorYAML declares an on_skip hint for no-match and an on_error
// hint (#6034 PR 1). argv_prefix keeps it pre-gate only.
const hintedDetectorYAML = `
apiVersion: cilock.detection/v0.1
name: hinted
pre:
  match:
    argv_prefix: [hinted-tool]
llm_hints:
  on_match: "hinted-tool fired"
  on_skip:
    no-match: "hinted did not fire: the command does not start with hinted-tool. Wrap the tool itself."
  on_error: "hinted-tool wrote no report. Add --output report.json so cilock can sign it."
`

func TestLLMHints_OnSkipAndOnErrorParse(t *testing.T) {
	d, err := ParseDetectorYAML([]byte(hintedDetectorYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !strings.HasPrefix(d.LLMHints.OnSkip[CauseNoMatch], "hinted did not fire") {
		t.Errorf("on_skip.no-match lost: %q", d.LLMHints.OnSkip)
	}
	if !strings.HasPrefix(d.LLMHints.OnError, "hinted-tool wrote no report") {
		t.Errorf("on_error lost: %q", d.LLMHints.OnError)
	}
}

// Every hintable cause is accepted, and every other key is refused: a typo
// in a cause name must fail the build, never silently not render.
func TestLLMHints_OnSkipKeysAreExactlyTheHintableCauses(t *testing.T) {
	doc := func(key string) string {
		return strings.Replace(hintedDetectorYAML, "    no-match:", "    "+key+":", 1)
	}
	for _, cause := range HintableSkipCauses {
		if _, err := ParseDetectorYAML([]byte(doc(cause))); err != nil {
			t.Errorf("on_skip.%s refused: %v", cause, err)
		}
	}
	for _, bad := range []string{"no_match", "nomatch", CauseSchemaError, CauseAlwaysOn, "match", ""} {
		_, err := ParseDetectorYAML([]byte(doc(`"` + bad + `"`)))
		if err == nil || !strings.Contains(err.Error(), "on_skip") {
			t.Errorf("on_skip key %q accepted (err=%v), want a refusal naming on_skip", bad, err)
		}
	}
	empty := strings.Replace(hintedDetectorYAML, `"hinted did not fire: the command does not start with hinted-tool. Wrap the tool itself."`, `""`, 1)
	if _, err := ParseDetectorYAML([]byte(empty)); err == nil {
		t.Error("an empty on_skip hint was accepted")
	}
}

// The planner copies the hint for the cause it recorded, and only that one.
func TestLLMHints_PlannerCarriesTheOnSkipHintForItsCause(t *testing.T) {
	reg := NewRegistry()
	reg.Register("hinted", []byte(hintedDetectorYAML))

	pre := RunPrePlanWith(reg, PrePlan{Argv: []string{"go", "build"}})
	if len(pre.Skip) != 1 || pre.Skip[0].Cause != CauseNoMatch {
		t.Fatalf("want one no-match skip, got %+v", pre.Skip)
	}
	if !strings.HasPrefix(pre.Skip[0].LLMHint, "hinted did not fire") {
		t.Errorf("no-match skip carries hint %q", pre.Skip[0].LLMHint)
	}

	post := RunPostPlanWith(reg, PostPlan{Pre: &pre})
	found := false
	for _, s := range post.Skip {
		if s.Attestor != "hinted" {
			continue
		}
		found = true
		if s.Cause != CausePreGateOnly || s.LLMHint != "" {
			t.Errorf("post-gate skip %+v: a cause with no declared hint must carry none", s)
		}
	}
	if !found {
		t.Error("post-gate plan recorded no skip for the pre-only detector")
	}
}
