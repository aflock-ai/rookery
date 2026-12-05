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
	"errors"
	"fmt"
	"sort"
	"time"
)

// PolicyPredicateV04 is the predicate type of a policy that may declare a
// step's Waiver and the policy's Additions menu. It carries everything v0.3
// does. A verifier that does not know the type refuses the policy
// (ReasonPolicyTypeUnknown), so a waiver or an addition is never dropped
// silently. Design: judge docs/design/planned/policy-additions-and-exceptions.md.
const PolicyPredicateV04 = "https://aflock.ai/policy/v0.4"

// StepWaiver lets a person the policy names waive the step for one change with
// a policy-exception/v0.1 attestation (attestation/policyinput). A step with
// no Waiver cannot be waived.
// +kubebuilder:object:generate=true
type StepWaiver struct {
	// Functionaries are the people who may sign the exception. Each must pin
	// certConstraint.minassurancelevel aal2 or aal3: an agent's leaf carries no
	// assurance level, so no agent can waive a step.
	Functionaries []Functionary `json:"functionaries" jsonschema:"title=Functionaries,description=People (minassurancelevel aal2 or aal3) who may sign a policy-exception for this step"`
	// MaxTTL caps an exception: it counts only before its signing time plus
	// MaxTTL, whatever expiry it states. A Go duration, e.g. "24h".
	MaxTTL string `json:"maxTtl" jsonschema:"title=Max TTL,description=Longest an exception counts after it was signed (Go duration such as 24h)"`
	// Separate refuses an exception signed by the owner of the agent that
	// pushed the change.
	Separate bool `json:"separate,omitempty" jsonschema:"title=Separate,description=The owner of the pushing agent may not sign the exception"`
}

// AdditionClass is one entry of the policy's additions menu: who may add the
// class to a change with a policy-addition/v0.1 attestation. Requesters holds
// RequesterSelf, the agent that pushed the change; Functionaries names any
// other signer who may. One of the two must be non-empty.
// +kubebuilder:object:generate=true
type AdditionClass struct {
	Requesters    []string      `json:"requesters,omitempty" jsonschema:"title=Requesters,description=self: the agent that pushed the change may add this class"`
	Functionaries []Functionary `json:"functionaries,omitempty" jsonschema:"title=Functionaries,description=Other signers who may add this class"`
}

// RequesterSelf is the requester spelling for the agent that pushed the change.
const RequesterSelf = "self"

// The reasons a policy is refused for waivers and additions. Keep them
// byte-identical: operators and consumers key on these strings.
const (
	// ReasonWaiverNeedsPolicyV04: a step declares waiver, or the policy
	// declares additions, and it was not decoded from a v0.4 envelope.
	ReasonWaiverNeedsPolicyV04 = "waiver-needs-policy-v0.4"
	// ReasonWaiverInvalid: a waiver names no functionary, a functionary that
	// is not a person at aal2 or above, or no positive maxTtl.
	ReasonWaiverInvalid = "waiver-invalid"
	// ReasonAdditionInvalid: an additions entry has an empty class, neither a
	// requester nor a functionary, or a requester other than self.
	ReasonAdditionInvalid = "addition-invalid"
	// ReasonAdditionsNotEvaluated: a well-formed additions menu, which this
	// verifier cannot honour yet because it does not read policy-addition
	// attestations. Ignoring the menu would require fewer steps than the
	// signed policy and its additions do, so the policy is refused.
	ReasonAdditionsNotEvaluated = "additions-not-evaluated"
)

// CheckWaivers reports, for a policy decoded by DecodePolicyEnvelope, whether
// its waivers and additions are ones this engine can honour. It is the same
// check verification runs first. Nil when the policy has none.
func (p Policy) CheckWaivers() error { return p.checkWaiversAndAdditions() }

func (p Policy) checkWaiversAndAdditions() error {
	for _, name := range p.sortedStepNames() {
		w := p.Steps[name].Waiver
		if w == nil {
			continue
		}
		if p.payloadVersion != policyVersionV04 {
			return needsV04(fmt.Sprintf("step %q declares waiver", name))
		}
		if err := w.check(); err != nil {
			return ErrPolicyRefused{Reason: ReasonWaiverInvalid, Detail: fmt.Sprintf("step %q: %v", name, err)}
		}
	}
	if p.Additions == nil {
		return nil
	}
	if p.payloadVersion != policyVersionV04 {
		return needsV04("the policy declares additions")
	}
	classes := make([]string, 0, len(p.Additions))
	for class := range p.Additions {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	for _, class := range classes {
		if err := checkAddition(class, p.Additions[class]); err != nil {
			return ErrPolicyRefused{Reason: ReasonAdditionInvalid, Detail: err.Error()}
		}
	}
	// A policy-addition turns on steps. A verifier that read the menu but not
	// the attestations would skip a step an agent asked for, so it refuses.
	if len(p.Additions) > 0 {
		return ErrPolicyRefused{Reason: ReasonAdditionsNotEvaluated,
			Detail: "the policy declares additions, and this verifier does not yet read policy-addition attestations; " +
				"it refuses rather than skip a step an addition would require"}
	}
	return nil
}

func needsV04(what string) error {
	return ErrPolicyRefused{Reason: ReasonWaiverNeedsPolicyV04,
		Detail: fmt.Sprintf("%s, which only a policy decoded from a %s envelope (policy.DecodePolicyEnvelope) may carry",
			what, PolicyPredicateV04)}
}

func (w StepWaiver) check() error {
	if len(w.Functionaries) == 0 {
		return errors.New("waiver names no functionary")
	}
	for i, f := range w.Functionaries {
		if rank := minAssuranceRanks[f.CertConstraint.MinAssuranceLevel]; rank < minAssuranceRanks["aal2"] {
			return fmt.Errorf("waiver functionary %d does not pin minassurancelevel aal2 or aal3, so an agent could sign it", i)
		}
	}
	d, err := time.ParseDuration(w.MaxTTL)
	if err != nil || d <= 0 {
		return fmt.Errorf("waiver maxTtl %q is not a positive duration", w.MaxTTL)
	}
	return nil
}

func checkAddition(class string, a AdditionClass) error {
	if class == "" {
		return errors.New("an additions entry names no class")
	}
	if len(a.Requesters) == 0 && len(a.Functionaries) == 0 {
		return fmt.Errorf("addition %q names no requester and no functionary", class)
	}
	for _, r := range a.Requesters {
		if r != RequesterSelf {
			return fmt.Errorf("addition %q requester %q: the only requester is %q; name other signers in functionaries", class, r, RequesterSelf)
		}
	}
	return nil
}

// StepsDeclaringWaiver returns, sorted, the keys of the steps in a policy
// document that carry a "waiver", plus "additions" when the document declares
// an additions menu. It reads only those members, so it works on a
// hand-authored source that is not yet a complete policy.
func StepsDeclaringWaiver(policyJSON []byte) []string {
	var doc struct {
		Steps map[string]struct {
			Waiver *json.RawMessage `json:"waiver"`
		} `json:"steps"`
		Additions *json.RawMessage `json:"additions"`
	}
	if json.Unmarshal(policyJSON, &doc) != nil {
		return nil
	}
	var names []string
	for name, step := range doc.Steps {
		if step.Waiver != nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if doc.Additions != nil {
		names = append(names, "additions")
	}
	return names
}
