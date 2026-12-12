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
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// PolicyPredicateV05 is the predicate type of a policy whose steps and
// externals may declare a pusher condition (appliesTo.pusher, unlessPusher).
// It carries everything v0.4 does. A verifier that does not know the type
// refuses the policy (ReasonPolicyTypeUnknown), so a condition is never
// dropped silently. Design: judge docs/design/planned/policy-pusher-scoped-steps.md.
const PolicyPredicateV05 = "https://aflock.ai/policy/v0.5"

// ExternalAppliesTo makes an external conditional on the push signer. Unlike a
// step's appliesTo it has no class.
// +kubebuilder:object:generate=true
type ExternalAppliesTo struct {
	Pusher string `json:"pusher" jsonschema:"title=Pusher,description=Exact verified push signer (an agent's URI SAN or a person's email) this external applies to"`
}

// maxPusherCondition is the longest pusher a condition may name: the length
// the platform accepts for a push signer subject.
const maxPusherCondition = 512

// The reasons a policy or a verification is refused for a pusher condition.
// Keep them byte-identical: operators and consumers key on these strings.
const (
	// ReasonPusherNeedsPolicyV05: a step or external declares a pusher
	// condition and the policy was not decoded from a v0.5 envelope.
	ReasonPusherNeedsPolicyV05 = "pusher-needs-policy-v0.5"
	// ReasonPusherConditionInvalid: a pusher value is empty, too long, holds
	// whitespace, a control or a glob character, or an external's appliesTo
	// names no pusher.
	ReasonPusherConditionInvalid = "pusher-condition-invalid"
	// ReasonPusherConditionConflict: one step or external declares both
	// appliesTo.pusher and unlessPusher.
	ReasonPusherConditionConflict = "pusher-condition-conflict"
	// ReasonPusherStepsVacuous: some push signer would have no non-optional
	// step without a class condition, and no required external, to satisfy.
	ReasonPusherStepsVacuous = "pusher-steps-vacuous"
	// ReasonPusherConditionReferenced: a step or external reads one whose
	// pusher condition differs from its own.
	ReasonPusherConditionReferenced = "pusher-condition-referenced"
	// ReasonPusherNeedsChange: the policy declares a pusher condition and the
	// verify was given no change (WithChange), or one with no pusher.
	ReasonPusherNeedsChange = "pusher-needs-change"
)

// pusherCond is the pusher condition of a step or an external: only (apply
// only for this signer), unless (skip for this signer), or neither.
type pusherCond struct{ only, unless string }

func (c pusherCond) declared() bool { return c.only != "" || c.unless != "" }

// admits reports whether an item with this condition applies to a push signed
// by pusher. The comparison is exact, byte for byte.
func (c pusherCond) admits(pusher string) bool {
	switch {
	case c.only != "":
		return pusher == c.only
	case c.unless != "":
		return pusher != c.unless
	}
	return true
}

func stepPusherCond(s Step) pusherCond {
	c := pusherCond{unless: s.UnlessPusher}
	if s.AppliesTo != nil {
		c.only = s.AppliesTo.Pusher
	}
	return c
}

func externalPusherCond(e ExternalAttestation) pusherCond {
	c := pusherCond{unless: e.UnlessPusher}
	if e.AppliesTo != nil {
		c.only = e.AppliesTo.Pusher
	}
	return c
}

// stepClass is the class condition of a step, "" when it has none.
func stepClass(s Step) string {
	if s.AppliesTo == nil {
		return ""
	}
	return s.AppliesTo.Class
}

func (p Policy) sortedExternalNames() []string {
	names := make([]string, 0, len(p.ExternalAttestations))
	for name := range p.ExternalAttestations {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// declaresPusherCondition reports whether any step or external declares a
// pusher condition (an external's appliesTo counts even with no pusher, so an
// empty one is refused rather than ignored).
func (p Policy) declaresPusherCondition() bool {
	for _, s := range p.Steps {
		if stepPusherCond(s).declared() {
			return true
		}
	}
	for _, e := range p.ExternalAttestations {
		if externalPusherCond(e).declared() || e.AppliesTo != nil {
			return true
		}
	}
	return false
}

// CheckPusherConditions reports, for a policy decoded by DecodePolicyEnvelope,
// whether its pusher conditions are ones this engine can honour. It is the
// same check verification runs first. Nil when the policy has none.
func (p Policy) CheckPusherConditions() error { return p.checkPusherConditions() }

func (p Policy) checkPusherConditions() error {
	if !p.declaresPusherCondition() {
		return nil
	}
	if p.payloadVersion < policyVersionV05 {
		return ErrPolicyRefused{Reason: ReasonPusherNeedsPolicyV05,
			Detail: fmt.Sprintf("a step or external declares appliesTo.pusher or unlessPusher, which only a policy decoded "+
				"from a %s envelope (policy.DecodePolicyEnvelope) may carry", PolicyPredicateV05)}
	}
	for _, name := range p.sortedStepNames() {
		if err := checkPusherCond(fmt.Sprintf("step %q", name), stepPusherCond(p.Steps[name])); err != nil {
			return err
		}
	}
	for _, name := range p.sortedExternalNames() {
		e := p.ExternalAttestations[name]
		if e.AppliesTo != nil && e.AppliesTo.Pusher == "" {
			return ErrPolicyRefused{Reason: ReasonPusherConditionInvalid,
				Detail: fmt.Sprintf("external %q: appliesTo names no pusher", name)}
		}
		if err := checkPusherCond(fmt.Sprintf("external %q", name), externalPusherCond(e)); err != nil {
			return err
		}
	}
	if err := p.checkPusherVacuity(); err != nil {
		return err
	}
	return p.checkPusherReferences()
}

func checkPusherCond(what string, c pusherCond) error {
	if c.only != "" && c.unless != "" {
		return ErrPolicyRefused{Reason: ReasonPusherConditionConflict,
			Detail: what + " declares both appliesTo.pusher and unlessPusher"}
	}
	for _, v := range []string{c.only, c.unless} {
		if v == "" {
			continue
		}
		if problem := pusherValueProblem(v); problem != "" {
			return ErrPolicyRefused{Reason: ReasonPusherConditionInvalid, Detail: fmt.Sprintf("%s: pusher %q %s", what, v, problem)}
		}
	}
	return nil
}

// pusherValueProblem says why v cannot name a push signer, "" when it can. A
// glob character is refused because the match is exact: a value holding one
// matches no certificate subject the platform issues.
func pusherValueProblem(v string) string {
	if len(v) > maxPusherCondition {
		return fmt.Sprintf("is longer than %d bytes", maxPusherCondition)
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "holds whitespace or a control character"
		}
	}
	if strings.ContainsAny(v, "*?[]{}") {
		return "holds a glob character; a pusher is matched exactly, never as a pattern"
	}
	return ""
}

// checkPusherVacuity refuses a policy under which some push signer has nothing
// to satisfy: no non-optional step without a class condition and no required
// external applies to it. Each identity the policy names is checked, and one
// it names nowhere.
func (p Policy) checkPusherVacuity() error {
	for _, pusher := range p.pusherCandidates() {
		if !p.pusherOwesSomething(pusher) {
			who := fmt.Sprintf("a push signed by %q", pusher)
			if pusher == "" {
				who = "a push signed by an identity the policy does not name"
			}
			return ErrPolicyRefused{Reason: ReasonPusherStepsVacuous,
				Detail: who + " has no required step without a class condition and no required external, so it would pass on no evidence"}
		}
	}
	return nil
}

// pusherCandidates is each identity a condition names, sorted, then "": an
// identity no condition names ("" is never a valid pusher value, and admits
// treats it as matching no only and no unless).
func (p Policy) pusherCandidates() []string {
	named := map[string]bool{}
	for _, s := range p.Steps {
		c := stepPusherCond(s)
		named[c.only], named[c.unless] = true, true
	}
	for _, e := range p.ExternalAttestations {
		c := externalPusherCond(e)
		named[c.only], named[c.unless] = true, true
	}
	delete(named, "")
	candidates := make([]string, 0, len(named)+1)
	for id := range named {
		candidates = append(candidates, id)
	}
	sort.Strings(candidates)
	return append(candidates, "")
}

// pusherOwesSomething reports whether a push signed by pusher must satisfy a
// non-optional step with no class condition or a required external.
func (p Policy) pusherOwesSomething(pusher string) bool {
	for _, s := range p.Steps {
		if !s.Optional && stepClass(s) == "" && stepPusherCond(s).admits(pusher) {
			return true
		}
	}
	for _, e := range p.ExternalAttestations {
		if e.Required && externalPusherCond(e).admits(pusher) {
			return true
		}
	}
	return false
}

func refusePusherReference(from, to, kind string) error {
	return ErrPolicyRefused{Reason: ReasonPusherConditionReferenced,
		Detail: fmt.Sprintf("%s reads %s through %s, and their pusher conditions differ", from, to, kind)}
}

// checkPusherReferences refuses a step or external that reads one whose
// pusher condition differs from its own: it could apply where what it reads
// was removed.
func (p Policy) checkPusherReferences() error {
	for _, name := range p.sortedStepNames() {
		if err := p.checkStepPusherReferences(name); err != nil {
			return err
		}
	}
	for _, name := range p.sortedExternalNames() {
		e := p.ExternalAttestations[name]
		from := externalPusherCond(e)
		reads := externalStepReads(e)
		for _, s := range sortedMapKeys(reads) {
			if to, ok := p.Steps[s]; ok && !sharesPusherCond(from, stepPusherCond(to)) {
				return refusePusherReference(fmt.Sprintf("external %q", name), fmt.Sprintf("step %q", s), reads[s])
			}
		}
	}
	return nil
}

func (p Policy) checkStepPusherReferences(name string) error {
	s := p.Steps[name]
	from := stepPusherCond(s)
	for _, e := range stepDependencyEdges(s) {
		if to, ok := p.Steps[e.to]; ok && !sharesPusherCond(from, stepPusherCond(to)) {
			return refusePusherReference(fmt.Sprintf("step %q", name), fmt.Sprintf("step %q", e.to), e.kind)
		}
	}
	for _, ext := range s.ExternalFrom {
		if to, ok := p.ExternalAttestations[ext]; ok && !sharesPusherCond(from, externalPusherCond(to)) {
			return refusePusherReference(fmt.Sprintf("step %q", name), fmt.Sprintf("external %q", ext), "externalFrom")
		}
	}
	return nil
}

// externalStepReads maps each step an external reads to how it reads it.
func externalStepReads(e ExternalAttestation) map[string]string {
	reads := map[string]string{}
	for _, s := range e.AttestationsFrom {
		reads[s] = "attestationsFrom"
	}
	for _, s := range e.SignersFrom {
		reads[s] = "signersFrom"
	}
	if e.SubjectFrom != nil {
		reads[e.SubjectFrom.Step] = "subjectFrom"
	}
	return reads
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// sharesPusherCond: what is read has no pusher condition, or the reader's
// exact one.
func sharesPusherCond(reader, read pusherCond) bool {
	return !read.declared() || reader == read
}

// pusherScoped returns the policy with the steps and externals that do not
// apply to the change's push signer removed. A policy with a pusher condition
// and no change, or a change with no pusher, is refused.
func (p Policy) pusherScoped(vo *verifyOptions) (Policy, error) {
	if !p.declaresPusherCondition() {
		return p, nil
	}
	if vo.change == nil || vo.change.Pusher == "" {
		return p, ErrPolicyRefused{Reason: ReasonPusherNeedsChange,
			Detail: "the policy has steps or externals conditional on the push signer; supply the change with its verified pusher (policy.WithChange)"}
	}
	pusher := vo.change.Pusher
	steps := make(map[string]Step, len(p.Steps))
	for name, s := range p.Steps {
		if stepPusherCond(s).admits(pusher) {
			steps[name] = s
		}
	}
	p.Steps = steps
	if p.ExternalAttestations != nil {
		externals := make(map[string]ExternalAttestation, len(p.ExternalAttestations))
		for name, e := range p.ExternalAttestations {
			if externalPusherCond(e).admits(pusher) {
				externals[name] = e
			}
		}
		p.ExternalAttestations = externals
	}
	return p, nil
}

// v05Members names, by presence and whatever the value, the members only a
// v0.5 policy may carry: a step's "unlessPusher" or "appliesTo"."pusher", and
// an external's "unlessPusher" or "appliesTo". Names match the way the policy
// decoder matches them (encoding/json folds case), and an explicit null counts.
func v05Members(policyJSON []byte) []string {
	var doc struct {
		Steps                map[string]json.RawMessage `json:"steps"`
		ExternalAttestations map[string]json.RawMessage `json:"externalAttestations"`
	}
	_ = json.Unmarshal(policyJSON, &doc)
	var names []string
	for name, raw := range doc.Steps {
		var step struct {
			UnlessPusher json.RawMessage `json:"unlessPusher"`
			AppliesTo    json.RawMessage `json:"appliesTo"`
		}
		if json.Unmarshal(raw, &step) != nil {
			continue
		}
		var at struct {
			Pusher json.RawMessage `json:"pusher"`
		}
		_ = json.Unmarshal(step.AppliesTo, &at)
		if len(step.UnlessPusher) > 0 || len(at.Pusher) > 0 {
			names = append(names, name)
		}
	}
	for name, raw := range doc.ExternalAttestations {
		var ext struct {
			UnlessPusher json.RawMessage `json:"unlessPusher"`
			AppliesTo    json.RawMessage `json:"appliesTo"`
		}
		if json.Unmarshal(raw, &ext) == nil && (len(ext.UnlessPusher) > 0 || len(ext.AppliesTo) > 0) {
			names = append(names, "externalAttestations."+name)
		}
	}
	sort.Strings(names)
	return names
}

// jsonNull is the JSON null literal.
const jsonNull = "null"

// refuseEmptyPusherMembers refuses a v0.5 payload whose unlessPusher or
// appliesTo.pusher is present but null or empty. The decoded Policy cannot
// tell such a member from an absent one, and an author who wrote it meant a
// condition: verifying without it would drop the condition.
func refuseEmptyPusherMembers(payload []byte) error {
	var doc struct {
		Steps                map[string]json.RawMessage `json:"steps"`
		ExternalAttestations map[string]json.RawMessage `json:"externalAttestations"`
	}
	// A payload this cannot read was already refused by the strict decoder.
	if json.Unmarshal(payload, &doc) == nil {
		for _, name := range sortedMapKeys(doc.Steps) {
			if problem := emptyPusherMember(doc.Steps[name], false); problem != "" {
				return ErrPolicyRefused{Reason: ReasonPusherConditionInvalid, Detail: fmt.Sprintf("step %q: %s", name, problem)}
			}
		}
		for _, name := range sortedMapKeys(doc.ExternalAttestations) {
			if problem := emptyPusherMember(doc.ExternalAttestations[name], true); problem != "" {
				return ErrPolicyRefused{Reason: ReasonPusherConditionInvalid, Detail: fmt.Sprintf("external %q: %s", name, problem)}
			}
		}
	}
	return nil
}

// emptyPusherMember names the pusher member of one step or external that is
// present but names no pusher, "" when there is none.
func emptyPusherMember(raw json.RawMessage, external bool) string {
	var item struct {
		UnlessPusher json.RawMessage `json:"unlessPusher"`
		AppliesTo    json.RawMessage `json:"appliesTo"`
	}
	if json.Unmarshal(raw, &item) != nil {
		return ""
	}
	// An external's appliesTo exists only to name a pusher, so a null one is
	// a condition that decodes to none. (A step's null appliesTo was "no
	// appliesTo" before v0.5 and stays so.)
	if external && string(bytes.TrimSpace(item.AppliesTo)) == jsonNull {
		return "appliesTo is present but names no pusher"
	}
	var at struct {
		Pusher json.RawMessage `json:"pusher"`
	}
	_ = json.Unmarshal(item.AppliesTo, &at)
	for _, m := range []struct {
		name string
		v    json.RawMessage
	}{{"unlessPusher", item.UnlessPusher}, {"appliesTo.pusher", at.Pusher}} {
		var s string
		if len(m.v) > 0 && (json.Unmarshal(m.v, &s) != nil || s == "") {
			return m.name + " is present but names no pusher"
		}
	}
	return ""
}

// StepsDeclaringPusher returns, sorted, the steps of a policy document that
// declare a pusher condition, and each external that does as
// "externalAttestations.<name>". A member counts by its presence, whatever its
// value. It reads only those members, so it works on a hand-authored source
// that is not yet a complete policy.
func StepsDeclaringPusher(policyJSON []byte) []string { return v05Members(policyJSON) }

// refuseV05Members refuses a v0.2, v0.3 or v0.4 payload that carries a v0.5
// member, null included: the strict decoder now knows the fields, and a
// verifier that predates v0.5 refuses them.
func refuseV05Members(payload []byte) error {
	if names := v05Members(payload); len(names) > 0 {
		return ErrPolicyRefused{Reason: ReasonPusherNeedsPolicyV05,
			Detail: fmt.Sprintf("%v declare(s) appliesTo.pusher or unlessPusher, which only a policy decoded from a %s envelope may carry",
				names, PolicyPredicateV05)}
	}
	return nil
}
