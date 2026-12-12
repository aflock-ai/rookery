// Copyright 2021 The Witness Contributors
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
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/storage"
	"github.com/open-policy-agent/opa/storage/inmem"
)

// regoEvalTimeout is the maximum duration allowed for a single Rego policy
// evaluation. This prevents malicious or poorly-written policies from causing
// denial of service through infinite loops or excessive computation. Running
// out of it produces no verdict: the evaluation is refused (ErrRegoEvaluationRefused,
// #9820), never recorded as a denial. A var so a test can force the deadline.
var regoEvalTimeout = 30 * time.Second

// disallowedBuiltins lists OPA builtins that must not be available to policy
// Rego code. http.send allows data exfiltration, net.lookup_ip_addr enables
// DNS-based exfiltration, and opa.runtime leaks process metadata.
var disallowedBuiltins = map[string]struct{}{
	"http.send":          {},
	"opa.runtime":        {},
	"net.lookup_ip_addr": {},
}

// restrictedCapabilities returns OPA capabilities with dangerous builtins removed.
func restrictedCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	filtered := make([]*ast.Builtin, 0, len(caps.Builtins))
	for _, b := range caps.Builtins {
		if _, blocked := disallowedBuiltins[b.Name]; !blocked {
			filtered = append(filtered, b)
		}
	}
	caps.Builtins = filtered
	return caps
}

func EvaluateRegoPolicy(attestor attestation.Attestor, policies []RegoPolicy, stepContext ...map[string]interface{}) error {
	if attestor == nil {
		if len(policies) == 0 {
			return nil
		}
		return fmt.Errorf("attestor must not be nil")
	}
	return EvaluateRegoPolicyForPredicateType(attestor, attestor.Type(), policies, stepContext...)
}

// EvaluateRegoPolicyForPredicateType is EvaluateRegoPolicy with the
// predicateType the evidence was signed under (the envelope's statement
// predicateType, or the collection entry's recorded type). Rego reads it as
// data.rookery.predicateType. It is passed separately because a legacy
// spelling resolves to the same attestor factory, so the attestor's own
// Type() cannot tell the two apart. The input document is unchanged.
func EvaluateRegoPolicyForPredicateType(attestor attestation.Attestor, predicateType string, policies []RegoPolicy, stepContext ...map[string]interface{}) error {
	// A human-request module belongs in the policy's humanRequest section
	// (humanrequest_section.go); in a step it is refused, never dropped.
	if err := refuseHumanRequestModules(policies); err != nil {
		return err
	}
	return evaluateRegoModules(attestor, predicateType, policies, stepContext...)
}

// evaluateRegoModules is EvaluateRegoPolicyForPredicateType once the module
// set is admitted.
func evaluateRegoModules(attestor attestation.Attestor, predicateType string, policies []RegoPolicy, stepContext ...map[string]interface{}) error {
	if len(policies) == 0 {
		return nil
	}

	if attestor == nil {
		return fmt.Errorf("attestor must not be nil")
	}

	// An attestor that already holds its policy-visible JSON is read where it
	// lies when the compiled backend can answer (evalbackend_tape.go).
	set := NewPolicySet(policies)
	if ev, why := tapeInputFor(attestor, stepContext, set); ev != nil {
		return evaluateRegoTape(attestor, predicateType, policies, set, ev)
	} else if why != "" {
		lazyDebugf("route tape not used: %s %s", why, lazyLabel(attestor.Type(), policies))
	}

	attestorJSON, err := json.Marshal(attestor)
	if err != nil {
		return err
	}

	decoder := json.NewDecoder(bytes.NewReader(attestorJSON))
	decoder.UseNumber()
	var attestorData interface{}
	if err := decoder.Decode(&attestorData); err != nil {
		return err
	}

	// When cross-step context is provided, wrap the input so Rego policies
	// can access other steps' attestation data via input.steps.<stepName>
	// and external attestations via input.external.<name>.
	input := buildRegoInput(attestorData, stepContext)

	// The engine only queries deny, so an `allow` no deny depends on would
	// read as a gate while gating nothing (#9820 E3, regoallow.go).
	if err := CheckRegoAllowUsed(policies); err != nil {
		return err
	}

	// A negation whose input read the compiler hoisted never fires on a
	// missing field. Logged as a warning here, and refused below when the
	// field is missing from this input (regolint.go, regostrict.go).
	warnRegoFailOpen(policies)

	// Use a timeout context to prevent DoS from malicious or poorly-written
	// Rego policies that loop indefinitely, and a memory budget so one cannot
	// allocate until that deadline either (#12646, regomemory.go). Both cover
	// the missing-field check below, which evaluates the same modules.
	ctx, cancel := context.WithTimeout(context.Background(), regoEvalTimeout)
	defer cancel()
	ctx, stop := withRegoMemoryBudget(ctx)
	defer stop()

	// Pick the engine for THIS evaluation. The compiled backend and page-fault
	// input compose per evaluation: an evaluation whose cross-step context holds
	// page-fault placeholders stays lazy; any other (Adobe's build step) is
	// compiled when supported, then lazy, then topdown (evalbackend_switch.go).
	placeholders := lazyInputEnabled.Load() && hasLazyPlaceholders(stepContext)
	router, compiled, why := routerFor(set, placeholders)
	started := time.Now()
	if lazyInputEnabled.Load() && !compiled {
		if !modulesUseInputWith(policies) {
			lazyChosen.Add(1)
			err := evaluateLazyRego(ctx, input, policies, attestor.Type(), predicateType)
			lazyRouteDebug("lazy", why, attestor.Type(), policies, started)
			return err
		}
		lazyDebugf("evaluation mode=strict (the policy set uses `with input.<path>`) %s", lazyLabel(attestor.Type(), policies))
	}
	// Convert the decoded input to OPA terms once; the deny pass and the
	// missing-field probe both evaluate this value (#19083).
	var parsedInput ast.Value
	if !compiled {
		var err error
		if parsedInput, err = regoInputValue(attestorData, stepContext, input); err != nil {
			return err
		}
	}
	// The deny query, then (only on an admit) the missing-field check: an
	// admit that rests on a deny body reading a missing field is not a pass
	// (#9820 E1). Both run behind the evaluation-backend seam (evalbackend.go).
	res, route, err := router.EvalTraced(ctx, EvalRequest{
		Set:           set,
		AttestorType:  attestor.Type(),
		PredicateType: predicateType,
		Input:         NewMapInput(input, parsedInput),
	})
	lazyRouteDebug(route.Backend, routeReason(why, route), attestor.Type(), policies, started)
	if err != nil {
		return err
	}
	return res.Err(attestor.Type())
}

// regoDataStore is the data document every evaluation of a policy set sees:
// data.rookery.predicateType. The deny query and the missing-field probe
// (regostrict.go) both take it from here, so a deny body gated on the
// predicate type reaches the same reads in both.
func regoDataStore(predicateType string) storage.Store {
	return inmem.NewFromObject(map[string]interface{}{"rookery": map[string]interface{}{"predicateType": predicateType}})
}

// evaluateRegoInput runs the deny query of every module against input and
// returns ErrPolicyDenied when any module denies. attestorType only labels
// errors. ProbeRegoEmptyPredicate shares it so the probe is the verifier's own
// evaluator, not a copy of it.
func evaluateRegoInput(ctx context.Context, input interface{}, policies []RegoPolicy, attestorType, predicateType string, parsedInput ...ast.Value) error { //nolint:gocognit,gocyclo,funlen
	if ctx.Err() != nil {
		return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: ctx.Err()}
	}
	query := ""
	denyPaths := map[string]struct{}{}
	regoOpts := []func(*rego.Rego){
		rego.Input(input),
		rego.Store(regoDataStore(predicateType)),
		rego.Capabilities(restrictedCapabilities()),
		rego.StrictBuiltinErrors(true),
	}
	if len(parsedInput) > 0 {
		regoOpts[0] = rego.ParsedInput(parsedInput[0])
	}
	for _, policy := range policies {
		policyString := string(policy.Module)
		parsedModule, err := ast.ParseModule(policy.Name, policyString)
		if err != nil {
			return err
		}
		warnLegacyStepsShape(policy.Name, policyString)

		packageDenyPathStr := fmt.Sprintf("%v.deny", parsedModule.Package.Path)
		// if packages share the same name we only want the package to show up once in our query.  rego will merge their deny results
		if _, ok := denyPaths[packageDenyPathStr]; !ok {
			query += fmt.Sprintf("%v.deny\n", parsedModule.Package.Path)
			denyPaths[packageDenyPathStr] = struct{}{}
		} else {
			// R3_183 (#6266): a second module declaring the same package name is
			// merged by OPA — their rules coexist in one package and can shadow
			// each other. Policies are signed/trusted input so this is not a live
			// bypass, but it is a footgun.
			if Hardening().RejectDuplicateRegoPackage {
				// Enforce (opt-in): reject the whole module set rather than merge.
				return fmt.Errorf("duplicate rego package name %v across modules; OPA merges same-package rules which can shadow each other — give each module a distinct package (#6266)", parsedModule.Package.Path)
			}
			// Warn-first (default): merge as before but surface the footgun loudly.
			log.Warnf("duplicate rego package name %v across modules — rules merge and can shadow each other (#6266)", parsedModule.Package.Path)
		}

		regoOpts = append(regoOpts, rego.ParsedModule(parsedModule))
	}

	// Block dangerous OPA builtins that could allow data exfiltration or
	// network access from within Rego policies.
	regoOpts = append(regoOpts, rego.UnsafeBuiltins(map[string]struct{}{
		"http.send":           {},
		"opa.runtime":         {},
		"net.lookup_ip_addr":  {},
		"net.cidr_contains":   {},
		"net.cidr_intersects": {},
		"net.cidr_merge":      {},
		"net.cidr_expand":     {},
	}))
	regoOpts = append(regoOpts, rego.StrictBuiltinErrors(true))

	regoOpts = append(regoOpts, rego.Query(query))
	r := rego.New(regoOpts...)

	rs, err := r.Eval(ctx)
	// The watchdog may have cancelled while OPA prepared the input; a short
	// query can still return success, which would admit over budget.
	if ctx.Err() != nil {
		return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: ctx.Err()}
	}
	if err != nil {
		// Out of time or memory (or cancelled) the engine answered nothing. That is a
		// refusal to answer, which the verifier returns unsigned, not a FAILED
		// verdict a warn-mode caller or a human override could admit (#9820 E8).
		if ctx.Err() != nil {
			return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: fmt.Errorf("rego policy evaluation for attestor type %s: %w", attestorType, err)}
		}
		return fmt.Errorf("rego policy evaluation error for attestor type %s: %w", attestorType, err)
	}

	// Security: if the result set is empty, one or more Rego modules didn't
	// define a 'deny' rule. In OPA, querying an undefined rule returns no
	// results. Without this check, a policy module missing 'deny' silently
	// passes — an attacker could supply a module with an irrelevant rule name
	// to bypass policy enforcement entirely.
	if len(rs) == 0 && len(denyPaths) > 0 {
		return fmt.Errorf("rego policy evaluation returned no results for attestor type %s: one or more policy modules may be missing a 'deny' rule", attestorType)
	}

	allDenyReasons := []string{}
	var denials []Denial
	// sawDenyElement is true whenever a non-empty deny list/set was returned,
	// regardless of whether its elements serialize to strings. The deny
	// DECISION must never depend on reason serializability: a non-string deny
	// element (e.g. deny[42]) is still a genuine denial and must fail closed.
	// (Upstream go-witness fails closed here with ErrRegoInvalidData; we match
	// that intent by always rejecting a non-empty deny.)
	sawDenyElement := false
	for _, expression := range rs {
		for _, value := range expression.Expressions {
			switch v := value.Value.(type) {
			case []interface{}:
				// OPA returns deny as a list: ["reason1", "reason2"]
				if len(v) > 0 {
					sawDenyElement = true
				}
				reasons, ds := flattenDeny(v)
				allDenyReasons = append(allDenyReasons, reasons...)
				denials = append(denials, ds...)
			case map[string]interface{}:
				// OPA returns deny[msg] as a set: {"reason1": true, "reason2": true}
				if len(v) > 0 {
					sawDenyElement = true
				}
				for reason := range v {
					allDenyReasons = append(allDenyReasons, reason)
				}
			default:
				return ErrRegoInvalidData{Path: value.Text, Expected: "[]interface{} or map[string]interface{}", Actual: value.Value}
			}
		}
	}

	if len(allDenyReasons) > 0 || sawDenyElement {
		return fmt.Errorf("rego policy evaluation failed for attestor type %s: %w", attestorType, ErrPolicyDenied{Reasons: allDenyReasons, Denials: denials, AttestorType: attestorType})
	}

	return nil
}

// buildRegoInput assembles the Rego input value for an attestor.
//
// When no stepContext is provided, input is the raw attestor JSON
// (backward-compatible shape).
//
// When stepContext is provided, input is wrapped with:
//   - input.attestation — the attestor JSON
//   - input.steps       — cross-step context from AttestationsFrom
//   - input.external    — external-attestation context (only when present)
//
// The external-attestation context travels through the same map as steps
// context under the reserved key externalAttestationsContextKey so callers
// only pass one map; this helper lifts it out.
// regoAttestationKey is where the predicate sits in a wrapped rego input.
const regoAttestationKey = "attestation"

func buildRegoInput(attestorData interface{}, stepContext []map[string]interface{}) interface{} {
	if len(stepContext) == 0 || stepContext[0] == nil {
		return attestorData
	}
	// R3_201 (#6266): once cross-step context is present the input is re-shaped
	// to {attestation, steps, external}, so a legacy module that references
	// top-level fields (input.name, input.subjects, ...) silently stops matching
	// — it evaluates against a shape those paths no longer exist in. Detecting
	// which modules still use the old shape is hard; warn loudly whenever the
	// wrap activates (warn-first; enforcement deferred) so the shape change is
	// visible. Behavior is unchanged. It fires on every evaluation, so it is
	// logged once per process and then at most once per
	// crossStepShapeWarnInterval with a suppressed count; one line per
	// evaluation buried every other warning.
	log.WarnEvery(crossStepShapeWarnInterval, "cross-step rego input shape active; legacy modules referencing top-level input fields (e.g. input.name) will silently not match (#6266)")
	stepsData, externalData, collectionData := splitStepAndExternalContext(stepContext[0])
	if _, ok := stepContext[0][signersContextKey]; ok {
		return externalRegoInput(attestorData, stepContext[0], collectionData)
	}
	wrapped := map[string]interface{}{
		"attestation": attestorData,
		"steps":       stepsData,
	}
	if externalData != nil {
		wrapped["external"] = externalData
	}
	// input.collection holds only verifier-derived fields (the verified TSA
	// time), absent when there are none (#10528).
	if collectionData != nil {
		wrapped["collection"] = collectionData
	}
	// Engine-owned: the verifier's served-main answer for a subjectFrom
	// external (external_subject_from.go). No predicate key can stand in.
	if served, ok := stepContext[0][servedMainContextKey]; ok {
		wrapped["servedMain"] = served
	}
	return wrapped
}

// externalRegoInput is an external's own input: the predicate and the verified
// signers, plus what its options add (signersFrom's stepSigners, subjectFrom's
// collection and served-main answer, related's related and self). Every member
// is engine-owned, so a predicate key cannot stand in.
func externalRegoInput(attestorData interface{}, ctx map[string]interface{}, collectionData map[string]interface{}) map[string]interface{} {
	in := map[string]interface{}{regoAttestationKey: attestorData, "signers": ctx[signersContextKey]}
	if stepSigners, ok := ctx[stepSignersContextKey]; ok {
		in["stepSigners"] = stepSigners
	}
	if steps, ok := ctx[stepAttestationsContextKey]; ok {
		in["steps"] = steps
	}
	if collectionData != nil {
		in["collection"] = collectionData
	}
	if served, ok := ctx[servedMainContextKey]; ok {
		in["servedMain"] = served
	}
	if mb, ok := ctx[mergeBaseContextKey]; ok {
		in["mergeBase"] = mb
	}
	if di, ok := ctx[diffIdentityContextKey]; ok {
		in["diffIdentity"] = di
	}
	if rel, ok := ctx[relatedContextKey]; ok {
		in["related"] = rel
		in["self"] = ctx[relatedSelfContextKey]
	}
	if peers, ok := ctx[peersContextKey]; ok {
		in["peers"] = peers
		in["self"] = ctx[relatedSelfContextKey]
	}
	return in
}

// servedMainContextKey carries a subjectFrom external's served-main answer
// into its rego input as input.servedMain.
const servedMainContextKey = "__servedMain__"

// engineOnlyContextKeys are the reserved entries an external's or step's own
// input carries; none of them is a step's data.
var engineOnlyContextKeys = map[string]bool{
	preparedStepsContextKey: true, signersContextKey: true, servedMainContextKey: true,
	mergeBaseContextKey: true, diffIdentityContextKey: true, stepSignersContextKey: true,
	stepAttestationsContextKey: true, relatedContextKey: true, relatedSelfContextKey: true,
	peersContextKey: true,
}

// splitStepAndExternalContext separates the cross-step entries from the
// external-attestation entry (stored under externalAttestationsContextKey) and
// the current collection's entry (under currentCollectionContextKey).
func splitStepAndExternalContext(ctx map[string]interface{}) (stepsData, externalData, collectionData map[string]interface{}) {
	stepsData = make(map[string]interface{}, len(ctx))
	for k, v := range ctx {
		if k == currentCollectionContextKey {
			if cm, ok := v.(map[string]interface{}); ok {
				collectionData = cm
			}
			continue
		}
		if engineOnlyContextKeys[k] {
			continue
		}
		if k == externalAttestationsContextKey {
			if em, ok := v.(map[string]interface{}); ok {
				externalData = em
			}
			continue
		}
		stepsData[k] = v
	}
	return stepsData, externalData, collectionData
}

// legacyStepsAccess matches input.steps.<step>.<something> and input.steps.<step>[...]. The
// bare form `input.steps.<step>` (an existence check) is not matched.
var legacyStepsAccess = regexp.MustCompile(`input\.steps\.[A-Za-z0-9_-]+(\[[^\]]*\]|\.[A-Za-z0-9_]+)`)

// warnLegacyStepsShape logs a deprecation warning when a rego module reads the per-type
// object input.steps.<step>.<type> instead of input.steps.<step>.collections. The old key
// exposes only one collection (the first in reference order); with several passed
// collections a rule written against it cannot see the others. Warn-only: the old shape
// keeps working. One warning per module.
func warnLegacyStepsShape(moduleName, module string) {
	for _, m := range legacyStepsAccess.FindAllStringSubmatch(module, -1) {
		if strings.HasPrefix(m[1], "."+stepCollectionsKey) {
			continue
		}
		log.Warnf("rego module %q: input.steps.<step>.<type> is deprecated; it shows only the first passed collection (by reference). Read input.steps.<step>.collections[] to see every passed collection.", moduleName)
		return
	}
}

// crossStepShapeWarnInterval: an hour, not 10 minutes. The text never changes
// and at 10 minutes it was still ~70 warn lines per 8 sampled hours across the
// pods (PRODLOG-19); hourly keeps it in every hour of logs.
const crossStepShapeWarnInterval = time.Hour
