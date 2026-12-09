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

// Package cigate reads the gate a repository's assigned, verified Pushgate
// policy defines and turns each step into what cilockd's CI tools may run
// (docs/design/planned/cilockd-mcp-ci.md sections 2 and 9, pieces 4 and 5).
// Nothing here reads the repository under test or the agent's request.
package cigate

import (
	"context"
	"sort"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policy/pinnedargv"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
)

// maxGateSteps bounds how many steps one release is resolved for: each costs a
// parse and two evaluations of its command-run rego. A step past the bound is
// listed as not runnable, never dropped.
const maxGateSteps = 64

// Reason codes for a step the resolver would not run. The text is constant:
// it never quotes the policy.
const (
	ReasonNoCommand       = "no-command"
	ReasonPinNotProved    = "pin-not-proved"
	ReasonAttestor        = "attestor-unsupported"
	ReasonTooManySteps    = "too-many-steps"
	ReasonDuplicateName   = "step-name-in-two-releases"
	reasonPinNotProvedWhy = "the step's command-run rego does not pin one whole argv in the form cilockd can prove: "
)

// productV04 is the product type with signed digest sources (#12498). cilock run
// records product/v0.3 today, so a step that requires v0.4 is one this resolver
// cannot run: it is named here, and refused, so a consumer of the v0.3 type
// states its position on v0.4 (the product-type ratchet) and a step is never
// run with a measurement it would not satisfy.
const productV04 = "https://aflock.ai/attestations/product/v0.4"

// attestorFlag maps an attestation type the policy may require to how cilock
// run produces it. An empty flag is an attestor every run records (command-run
// is the wrapped command, material and product are default-on, environment is
// not selected by -a here but recorded when listed). A type absent from this
// table, or at another version, is one cilockd cannot produce from the policy
// alone: an attestor that needs options (test-results, sarif, base-ancestry)
// takes them from flags the policy does not carry, so the step is not
// runnable rather than run with a measurement the policy did not name.
var attestorFlag = map[string]string{
	commandrun.V02PredicateType:                         "",
	"https://aflock.ai/attestations/material/v0.3":      "",
	"https://aflock.ai/attestations/product/v0.3":       "",
	"https://aflock.ai/attestations/git/v0.1":           "git",
	"https://aflock.ai/attestations/environment/v0.1":   "environment",
	"https://aflock.ai/attestations/alps-evidence/v0.1": "alps-evidence",
}

// ResolveSteps returns the policy's steps in name order, each runnable only
// when its argv is proved by PinnedArgv and every attestation type it
// requires maps to an attestor cilock run can produce from its name alone.
func ResolveSteps(ctx context.Context, pol policy.Policy) []cilockd.CIStep {
	names := make([]string, 0, len(pol.Steps))
	for name := range pol.Steps {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]cilockd.CIStep, 0, len(names))
	for i, name := range names {
		step := pol.Steps[name]
		cs := cilockd.CIStep{Name: name}
		if i >= maxGateSteps {
			cs.NotRunnable = &cilockd.CIReason{Code: ReasonTooManySteps, Why: "the release has more steps than cilockd resolves"}
		} else if argv, attestors, why := resolveStep(ctx, step); why != nil {
			cs.NotRunnable = why
		} else {
			cs.Argv, cs.Attestors = argv, attestors
		}
		out = append(out, cs)
	}
	return out
}

func resolveStep(ctx context.Context, step policy.Step) ([]string, []string, *cilockd.CIReason) {
	var flags []string
	hasCommand := false
	for _, a := range step.Attestations {
		if a.Type == productV04 {
			return nil, nil, &cilockd.CIReason{Code: ReasonAttestor, Why: "the step requires product/v0.4, which cilock run does not record yet"}
		}
		flag, ok := attestorFlag[a.Type]
		if !ok {
			return nil, nil, &cilockd.CIReason{Code: ReasonAttestor, Why: "the step requires an attestation type cilockd cannot produce from the policy alone"}
		}
		if a.Type == commandrun.V02PredicateType {
			hasCommand = true
		}
		if flag != "" && !contains(flags, flag) {
			flags = append(flags, flag)
		}
	}
	if !hasCommand {
		return nil, nil, &cilockd.CIReason{Code: ReasonNoCommand, Why: "the step requires no command-run attestation, so there is no command to run"}
	}
	argv, err := pinnedargv.PinnedArgv(ctx, step)
	if err != nil {
		return nil, nil, &cilockd.CIReason{Code: ReasonPinNotProved, Why: reasonPinNotProvedWhy + err.Error()}
	}
	sort.Strings(flags)
	return argv, flags, nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
