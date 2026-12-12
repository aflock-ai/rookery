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

package cli

import (
	_ "embed"
	"encoding/base64"
	"fmt"
)

// The review goal: a signed code review of the pushed commit, with Pushgate's
// diff identity on, so a review stays valid across a merge of the target
// branch when the change's own diff is unchanged (the Pushgate contract
// "Review across a merge of main (diff identity)"). Unlike the other goals it
// writes an external attestation, not a step, plus the push-metadata step the
// rule reads the pusher from. The reviewer is a slot the author fills: the
// template trusts no reviewer it was not told about.

const (
	goalIDReview         = "review"
	reviewExternalName   = "code-review"
	reviewPredicateType  = "https://aflock.ai/attestations/code-review/v0.5"
	reviewCommitSubject  = reviewPredicateType + "/commithash:"
	reviewMaxAge         = "336h"
	reviewPushStep       = pushSignerStep
	reviewRuleName       = "review"
	reviewReviewerSlotID = "reviewer-identity"

	draftKeyFunctionaries = "functionaries"
	draftKeyAttestations  = "attestations"
	draftKeyRoots         = "roots"
	draftKeyModule        = "module"
)

//go:embed policy_template_review.rego
var reviewRuleModule string

// addNamedStep is --add-step's goal: any goal but review, which adds a step
// and an external of its own and is chosen when the draft is created.
func addNamedStep(doc draftDoc, id enrolledIdentity, stepName, goalID string, o templateOptions) ([]string, error) {
	if goalID == goalIDReview {
		return nil, fmt.Errorf("the review goal adds the %s step and the %s external, not a step you name. Next: create the draft with `cilock policy template --goal review ...`", reviewPushStep, reviewExternalName)
	}
	return addGoalSteps(doc, id, stepName, goalID, o)
}

// addReviewGoal writes the push-metadata step and the code-review external.
// The options that shape a step's evidence (--traced, --rule, --artifacts-from,
// --attestations-from, --attestor) do not apply to either, so a draft asked for
// with them and the review goal is refused before anything is written: the
// author would otherwise get a review gate without the controls they asked for.
func addReviewGoal(doc draftDoc, id enrolledIdentity, o templateOptions) ([]string, error) {
	if o.traced || len(o.rules) > 0 || len(o.artifactsFrom) > 0 || len(o.attestationsFrom) > 0 || len(o.attestors) > 0 {
		return nil, fmt.Errorf("--goal review takes none of --traced, --rule, --artifacts-from, --attestations-from or --attestor: they shape a step's evidence, and the review goal's push-metadata step and code-review external take none. Next: create the draft with --goal review alone, then add other goals with `cilock policy template -p <draft> --add-step <name> --goal <id> ...`")
	}
	steps := draftSteps(doc)
	if _, ok := steps[reviewPushStep]; ok {
		return nil, fmt.Errorf("the draft already has a %s step; the review goal adds it. Next: start a new draft with --goal review, or remove that step", reviewPushStep)
	}
	exts, _ := doc["externalAttestations"].(map[string]any)
	if exts == nil {
		exts = map[string]any{}
	}
	if _, ok := exts[reviewExternalName]; ok {
		return nil, fmt.Errorf("the draft already requires %s", reviewExternalName)
	}
	steps[reviewPushStep] = map[string]any{
		draftKeyName:          reviewPushStep,
		draftKeyFunctionaries: []any{agentFunctionary(id.trustDomain, id.tenantID)},
		draftKeyAttestations:  []any{map[string]any{draftKeyType: typeGit}},
	}
	exts[reviewExternalName] = map[string]any{
		draftKeyName:          reviewExternalName,
		"predicateType":       reviewPredicateType,
		"required":            true,
		"commitSubject":       reviewCommitSubject,
		"timestampConstraint": map[string]any{"maxAge": reviewMaxAge},
		"signerInput":         true,
		"mergeBase":           true,
		"diffIdentity":        true,
		"signersFrom":         []any{reviewPushStep},
		draftKeyFunctionaries: []any{reviewerFunctionarySlot()},
		"regopolicies": []any{map[string]any{
			draftKeyName:   reviewRuleName,
			draftKeyModule: base64.StdEncoding.EncodeToString([]byte(reviewRuleModule)),
		}},
	}
	doc["externalAttestations"] = exts
	return []string{reviewPushStep, reviewExternalName}, nil
}

// reviewerFunctionarySlot is the reviewer's identity, which only the author
// knows: the SPIFFE URI of the enrolled reviewer agent, never a wildcard over
// the tenant's agents, which would
// let the agent that pushed a change review it under another session.
func reviewerFunctionarySlot() map[string]any {
	return map[string]any{
		draftKeyType: functionaryTypeRoot,
		"certConstraint": map[string]any{
			"commonname":    "*",
			"dnsnames":      []any{"*"},
			"emails":        []any{"*"},
			"organizations": []any{"*"},
			"uris": []any{fillSlot(reviewReviewerSlotID,
				"the SPIFFE URI of the enrolled agent that signs your code reviews (cilock agent status on the reviewer; an email does not match here); edit this value in the draft")},
			draftKeyRoots: []any{platformFulcioRoot},
		},
	}
}
