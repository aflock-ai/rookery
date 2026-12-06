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

// Decide classifies a verification the way formal/policy-exceptions'
// evaluate does, so a caller such as Pushgate's Needs you never reads
// functionaries itself: allow; held, waiting for a person on the named steps;
// refused, naming the steps a machine can still supply; or refused because
// the change list was incomplete (scope.Incomplete), so no person is asked
// on a guess. verified and results are Verify's verdict and step results: a
// step absent from them did not apply to the change, an optional step is
// never an obligation, and a step a policy-exception waived counts as
// satisfied. A refusal no step explains (an external attestation, a policy
// with nothing verified) is refused-missing with no step named: Decide never
// allows what Verify refused.
func (p Policy) Decide(verified bool, results map[string]StepResult, scope *ClassScope) Decision {
	var failing []string
	for _, name := range p.sortedStepNames() {
		r, ok := results[name]
		if !ok || p.Steps[name].Optional || r.Analyze() || r.Waived != nil {
			continue
		}
		failing = append(failing, name)
	}
	if len(failing) == 0 && !verified {
		return Decision{Verdict: VerdictRefusedMissing, Steps: []string{}}
	}
	return decide(p, failing, scope != nil && scope.Incomplete)
}
