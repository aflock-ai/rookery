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

package policy

import (
	"fmt"
	"slices"
)

// AttestationsFrom and Step.Optional: evidence an external needs only
// sometimes. A code review that left generated files out of the diff it read
// is a review of the whole change only beside a signed regeneration of those
// files for the same commit (judge
// docs/design/planned/code-review-excluded-generated.md, D40). That proof is a
// collection like any step's, but most pushes have none, so its step is
// Optional: verified like any step, never required. The review's external
// names it in AttestationsFrom and reads every passed collection of it as
// input.steps.<step>.collections, the shape buildStepContextChecked gives a
// step's own AttestationsFrom. A named step with no passed collection is an
// empty list, so a rule sees "no proof", never a missing key.
//
// Like SignersFrom, such an external is decided after the steps, alone, and
// lazy step satisfaction is off for the policy: a step that stopped at its
// first pass would hide the collections it never read.

// stepAttestationsContextKey carries input.steps for an external from
// verifyExternalAttestations to buildRegoInput. Not a valid step name.
const stepAttestationsContextKey = "__step_attestations__"

// decidedAfterSteps reports whether the external reads the steps' results
// (their signers or their attestations), and so is decided after them.
func (ext ExternalAttestation) decidedAfterSteps() bool {
	return len(ext.SignersFrom) > 0 || len(ext.AttestationsFrom) > 0
}

// hasLateExternal reports whether any external is decided after the steps.
func (p Policy) hasLateExternal() bool {
	for _, ext := range p.ExternalAttestations {
		if ext.decidedAfterSteps() {
			return true
		}
	}
	return false
}

// stepAttestationsInto adds input.steps for an AttestationsFrom external to
// its rego context. Ambiguous evidence (a passed collection carrying two
// bodies of one type) refuses the candidate rather than show the rule one.
func stepAttestationsInto(ext ExternalAttestation, steps map[string]StepResult, regoCtx map[string]interface{}) error {
	if len(ext.AttestationsFrom) == 0 {
		return nil
	}
	built, err := buildStepContextChecked(ext.AttestationsFrom, steps)
	if err != nil {
		return fmt.Errorf("attestationsFrom: %w", err)
	}
	out := make(map[string]interface{}, len(ext.AttestationsFrom))
	for _, name := range ext.AttestationsFrom {
		data, ok := built[name].(map[string]interface{})
		if !ok {
			data = map[string]interface{}{}
		}
		if _, ok := data[stepCollectionsKey]; !ok {
			data[stepCollectionsKey] = []interface{}{}
		}
		out[name] = data
	}
	regoCtx[stepAttestationsContextKey] = out
	return nil
}

// validateOptionalSteps refuses an optional step that is not plain evidence
// for an external: one no external's attestationsFrom names (it would verify
// for nothing), one another step reads (that step could then depend on
// evidence no push must carry), one with appliesTo (two kinds of "not
// required" on one step), and a policy whose every step is optional and whose
// externals are all optional (it would require nothing). A required external
// over optional steps alone is the lander's derived review policy.
func (p Policy) validateOptionalSteps() error {
	read := map[string]bool{}
	for _, ext := range p.ExternalAttestations {
		for _, s := range ext.AttestationsFrom {
			read[s] = true
		}
	}
	optional, required := 0, 0
	for _, name := range sortedNames(p.Steps) {
		step := p.Steps[name]
		if !step.Optional {
			required++
			continue
		}
		optional++
		switch {
		case step.AppliesTo != nil:
			return fmt.Errorf("optional step %q cannot also declare appliesTo", name)
		case !read[name]:
			return fmt.Errorf("optional step %q is read by no external's attestationsFrom", name)
		}
		if reader := p.stepReading(name); reader != "" {
			return fmt.Errorf("step %q reads optional step %q; only an external's attestationsFrom may", reader, name)
		}
	}
	if optional > 0 && required == 0 {
		for _, ext := range p.ExternalAttestations {
			if ext.Required {
				return nil
			}
		}
		return fmt.Errorf("every step is optional and no external is required: the policy would require nothing")
	}
	return nil
}

// stepReading is the first step, by name, that reads step through
// attestationsFrom or artifactsFrom, or "".
func (p Policy) stepReading(step string) string {
	for _, name := range sortedNames(p.Steps) {
		other := p.Steps[name]
		if slices.Contains(other.AttestationsFrom, step) || slices.Contains(other.ArtifactsFrom, step) {
			return name
		}
	}
	return ""
}
