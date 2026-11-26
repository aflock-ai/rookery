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

// SignersFrom: an external's Rego may read who signed a step, as the engine
// verified it. A code review must not be signed by whoever pushed the commit
// it reviews; the pusher is the signer of the push's own evidence (a step),
// and a predicate field naming it would be the reviewer's claim. So the engine
// hands the rule the step's signers: input.stepSigners.<step> lists
// signerFacts of the functionary-matched verifiers of every passed collection
// of that step, in the order the step's results hold them.
//
// The external is decided after the steps (and after subjectFrom), alone, so
// the steps it reads are final. Validate refuses a step that reads it
// (externalFrom), since that step would be judged before it is decided, and
// lazy step satisfaction is off for such a policy, since a step that stopped
// at its first pass would hide the signers of the collections it never read.

// stepSignersContextKey carries input.stepSigners from
// verifyExternalAttestations to buildRegoInput. Not a valid step name.
const stepSignersContextKey = "__step_signers__"

// stepSignerFacts is input.stepSigners: for each named step, the signer facts
// of every passed collection's functionary-matched verifiers. A step with no
// passed collection, or none in steps (the class scope dropped it), is an
// empty list: the rule sees that no one signed it, never a missing key.
func stepSignerFacts(names []string, steps map[string]StepResult) map[string]interface{} {
	out := make(map[string]interface{}, len(names))
	for _, name := range names {
		list := []interface{}{}
		for _, pc := range steps[name].Passed {
			list = append(list, factList(pc.Collection.ValidFunctionaries)...)
		}
		out[name] = list
	}
	return out
}

// validateSignersFrom refuses a signersFrom external the engine cannot decide
// after the steps (validateLateExternal), then the attestationsFrom externals
// and optional steps (external_attestations_from.go).
func (p Policy) validateSignersFrom() error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if err := p.validateLateExternal(name, ext, "signersFrom", ext.SignersFrom, "input.stepSigners"); err != nil {
			return err
		}
		if err := p.validateLateExternal(name, ext, "attestationsFrom", ext.AttestationsFrom, "input.steps"); err != nil {
			return err
		}
	}
	return p.validateOptionalSteps()
}

// validateLateExternal refuses an external that reads steps through field
// (signersFrom, attestationsFrom) when the engine cannot decide it after the
// steps: one without signerInput (its Rego has no reads), one naming an
// unknown or repeated step, one that is also keyed by evidence or carries AI
// policies, and one a step reads through externalFrom.
func (p Policy) validateLateExternal(name string, ext ExternalAttestation, field string, steps []string, reads string) error {
	if len(steps) == 0 {
		return nil
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("external attestation %q: %s: %s", name, field, fmt.Sprintf(format, args...))
	}
	switch {
	case !ext.SignerInput:
		return bad("needs signerInput: the steps are read as %s", reads)
	case ext.SubjectFrom != nil:
		return bad("does not combine with subjectFrom")
	case len(ext.AiPolicies) > 0:
		return bad("AI policies are not supported")
	}
	for i, step := range steps {
		if _, ok := p.Steps[step]; !ok {
			return bad("unknown step %q", step)
		}
		if slices.Contains(steps[:i], step) {
			return bad("step %q is named twice", step)
		}
	}
	for _, stepName := range sortedNames(p.Steps) {
		if slices.Contains(p.Steps[stepName].ExternalFrom, name) {
			return bad("step %q reads it through externalFrom, but it is decided after the steps", stepName)
		}
	}
	return nil
}
