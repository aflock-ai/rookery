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
	"encoding/json"
	"fmt"
	"slices"
	"sort"
)

// PolicyPredicateV03 is the predicate type of a policy whose steps may declare
// Step.AppliesTo. It carries everything v0.2 does, Step.About included. A
// verifier that does not know the type refuses the policy
// (ReasonPolicyTypeUnknown), so it never verifies with the clause dropped.
const PolicyPredicateV03 = "https://aflock.ai/policy/v0.3"

// StepAppliesTo makes a step conditional: it is required only when the change
// under verification touches the named class of a class map
// (attestation/classmap). A step with no AppliesTo is always required.
// +kubebuilder:object:generate=true
type StepAppliesTo struct {
	Class string `json:"class,omitempty" jsonschema:"title=Class,description=Review class that makes this step required"`
	// Pusher makes the step required only when the push signer is exactly
	// this identity. Requires policy predicate type PolicyPredicateV05; see
	// pusher_scope.go.
	Pusher string `json:"pusher,omitempty" jsonschema:"title=Pusher,description=Exact verified push signer (the URI SAN of an agent or the email of a person) this step applies to. Requires policy predicate type https://aflock.ai/policy/v0.5."`
}

// The reasons a policy or a verification is refused for appliesTo. Keep them
// byte-identical: operators and consumers key on these strings.
const (
	// ReasonAppliesToNeedsPolicyV03: a step declares appliesTo and the policy
	// was not decoded from a policy v0.3 envelope.
	ReasonAppliesToNeedsPolicyV03 = "applies-to-needs-policy-v0.3"
	// ReasonAppliesToEmptyClass: a step's appliesTo names no class.
	ReasonAppliesToEmptyClass = "applies-to-empty-class"
	// ReasonAllStepsConditional: every step is conditional, so a change that
	// touches no class would pass with no evidence at all.
	ReasonAllStepsConditional = "all-steps-conditional"
	// ReasonConditionalStepReferenced: a step reads a conditional step of
	// another class (or an unconditional step reads one), so it could depend on
	// a step that was not required.
	ReasonConditionalStepReferenced = "conditional-step-referenced"
	// ReasonClassScopeMissing: the policy has conditional steps and the caller
	// supplied no class scope. Without one the engine cannot know which apply.
	ReasonClassScopeMissing = "class-scope-missing"
)

// ClassScope is what the caller learned about the change from a class map: the
// classes it touches, and whether the change list was incomplete. Classes comes
// from classmap.ClassMap.Classify, which on an incomplete change list returns
// every class the map names, so an incomplete change applies every step whose
// class some map entry can reach. A class no entry names holds no path, so its
// step cannot apply to any complete change either. Incomplete is reported for
// the record; selection reads Classes only, so a hand-built scope must fill it.
type ClassScope struct {
	Classes    []string `json:"classes"`
	Incomplete bool     `json:"incomplete"`
	MapDigest  string   `json:"map_digest,omitempty"`
}

// WithClassScope supplies the class scope of the change. A policy with
// conditional steps is refused without it.
func WithClassScope(s ClassScope) VerifyOption {
	return func(vo *verifyOptions) { vo.classScope = &s }
}

// Applicability says which steps a class scope makes required.
type Applicability struct {
	Applied       []string `json:"applied"`
	NotApplicable []string `json:"not_applicable"`
	Classes       []string `json:"classes"`
	Incomplete    bool     `json:"incomplete"`
	MapDigest     string   `json:"map_digest,omitempty"`
}

// Applicability reports, sorted, which steps are required under the scope. A
// step with no appliesTo is always applied. A nil scope applies every step.
func (p Policy) Applicability(s *ClassScope) Applicability {
	a := Applicability{Applied: []string{}, NotApplicable: []string{}, Classes: []string{}}
	if s != nil {
		a.Classes = append(a.Classes, s.Classes...)
		sort.Strings(a.Classes)
		a.Incomplete, a.MapDigest = s.Incomplete, s.MapDigest
	}
	for _, name := range p.sortedStepNames() {
		if p.stepApplies(name, s) {
			a.Applied = append(a.Applied, name)
		} else {
			a.NotApplicable = append(a.NotApplicable, name)
		}
	}
	return a
}

func (p Policy) stepApplies(name string, s *ClassScope) bool {
	class := stepClass(p.Steps[name])
	if class == "" || s == nil {
		return true
	}
	return slices.Contains(s.Classes, class)
}

// CheckAppliesTo reports, for a policy decoded by DecodePolicyEnvelope, whether
// its appliesTo clauses are ones this engine can honour (an empty class, every
// step conditional, a step reading a conditional step of another class). It is
// the same check verification runs first, so an authoring surface can refuse a
// draft that every push would be refused for. Nil when the policy has none.
func (p Policy) CheckAppliesTo() error { return p.checkStepAppliesTo() }

// checkStepAppliesTo refuses, before any evidence is read, a policy whose
// appliesTo this engine cannot honour: any appliesTo outside a policy decoded
// from a v0.3 envelope, an empty class, a policy with no unconditional step,
// and a step that reads a conditional step it does not share a class with.
func (p Policy) checkStepAppliesTo() error {
	conditional := 0
	for _, name := range p.sortedStepNames() {
		at := p.Steps[name].AppliesTo
		if at == nil {
			continue
		}
		if p.payloadVersion < policyVersionV03 {
			return ErrPolicyRefused{Reason: ReasonAppliesToNeedsPolicyV03,
				Detail: fmt.Sprintf("step %q declares appliesTo, which only a policy decoded from a %s envelope "+
					"(policy.DecodePolicyEnvelope) may carry", name, PolicyPredicateV03)}
		}
		if at.Class == "" {
			// A v0.5 appliesTo may name only a pusher (pusher_scope.go).
			if at.Pusher != "" {
				continue
			}
			return ErrPolicyRefused{Reason: ReasonAppliesToEmptyClass, Detail: fmt.Sprintf("step %q: appliesTo names no class", name)}
		}
		// Only a class makes a step conditional here; a pusher-only
		// appliesTo is the pusher rules' (checkPusherVacuity).
		conditional++
	}
	if conditional == 0 {
		return nil
	}
	if conditional == len(p.Steps) {
		return ErrPolicyRefused{Reason: ReasonAllStepsConditional,
			Detail: "every step declares appliesTo; at least one step must apply to every change"}
	}
	for _, name := range p.sortedStepNames() {
		from := stepClass(p.Steps[name])
		for _, e := range stepDependencyEdges(p.Steps[name]) {
			to := stepClass(p.Steps[e.to])
			if to != "" && from != to {
				return ErrPolicyRefused{Reason: ReasonConditionalStepReferenced,
					Detail: fmt.Sprintf("step %q reads conditional step %q (class %q) through %s", name, e.to, to, e.kind)}
			}
		}
	}
	return nil
}

// scoped returns the policy with the steps the class scope does not require
// removed. Unscoped, a policy with conditional steps is refused.
func (p Policy) scoped(vo *verifyOptions) (Policy, error) {
	if !slices.ContainsFunc(p.sortedStepNames(), func(n string) bool { return stepClass(p.Steps[n]) != "" }) {
		return p, nil
	}
	if vo.classScope == nil {
		return p, ErrPolicyRefused{Reason: ReasonClassScopeMissing,
			Detail: "the policy has steps that apply to a class; supply the class scope of the change (policy.WithClassScope)"}
	}
	kept := make(map[string]Step, len(p.Steps))
	for name, step := range p.Steps {
		if p.stepApplies(name, vo.classScope) {
			kept[name] = step
		}
	}
	p.Steps = kept
	return p, nil
}

// StepsDeclaringAppliesTo returns, sorted, the keys of the steps in a policy
// document that carry an "appliesTo". It reads only steps.<key>.appliesTo, so
// it works on a hand-authored source that is not yet a complete policy.
func StepsDeclaringAppliesTo(policyJSON []byte) []string {
	var doc struct {
		Steps map[string]struct {
			AppliesTo *json.RawMessage `json:"appliesTo"`
		} `json:"steps"`
	}
	if json.Unmarshal(policyJSON, &doc) != nil {
		return nil
	}
	var names []string
	for name, step := range doc.Steps {
		if step.AppliesTo != nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
