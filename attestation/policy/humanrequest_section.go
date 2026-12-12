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
	"regexp"

	"github.com/open-policy-agent/opa/ast"
)

// humanRequestPackages are the packages that belong in a policy's
// humanRequest section, never in a step or external attestation (judge's
// docs/design/planned/human-request.md, the human-request release section).
// Matched exactly: judge.humanrequestx is an ordinary package.
var humanRequestPackages = map[string]bool{
	"data.judge.humanrequest":     true,
	"data.judge.humanrequest.lib": true,
}

// humanRequestClause finds a human-request package clause in a module that
// does not parse: the dotted spelling and the bracketed one
// (judge["humanrequest"]), with or without .lib.
var humanRequestClause = regexp.MustCompile(`(?m)^\s*package\s+judge(\.humanrequest|\["humanrequest"\])(\.lib|\["lib"\])?\s*(#.*)?$`)

// refuseHumanRequestModules refuses a module set that carries a module in a
// human-request package. Nothing is dropped: the evaluation is refused, so a
// release cannot pass by placing a gate rule where the push evaluation would
// not look. A module that does not parse but declares a human-request package
// is refused with its parse error: on an optional external no evaluator
// would ever report it. Any other module that does not parse is left to the
// evaluator, as before.
func refuseHumanRequestModules(policies []RegoPolicy) error {
	for _, p := range policies {
		parsed, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil || parsed == nil || parsed.Package == nil {
			if humanRequestClause.Match(p.Module) {
				return fmt.Errorf("rego module %q declares a human-request package and does not parse (%v); it belongs in the policy's humanRequest section, not in a step or external attestation", p.Name, err)
			}
			continue
		}
		if pkg := parsed.Package.Path.String(); humanRequestPackages[pkg] {
			return fmt.Errorf("rego module %q declares package %s, which belongs in the policy's humanRequest section, not in a step or external attestation; the push evaluation refuses it", p.Name, pkg[len("data."):])
		}
	}
	return nil
}

// refuseHumanRequestModulesAnywhere refuses a policy that declares a module in
// a human-request package in any step's attestations or any external
// attestation, before any evidence is matched. A per-evaluation check alone
// would miss a module on an optional external, or on a step whose evidence
// never arrives, and the push would pass with the prohibited module in the
// release.
func (p Policy) refuseHumanRequestModulesAnywhere() error {
	for _, name := range sortedNames(p.Steps) {
		for _, a := range p.Steps[name].Attestations {
			if err := refuseHumanRequestModules(a.RegoPolicies); err != nil {
				return fmt.Errorf("step %q: %w", name, err)
			}
		}
	}
	for _, name := range sortedNames(p.ExternalAttestations) {
		if err := refuseHumanRequestModules(p.ExternalAttestations[name].RegoPolicies); err != nil {
			return fmt.Errorf("external attestation %q: %w", name, err)
		}
	}
	return nil
}
