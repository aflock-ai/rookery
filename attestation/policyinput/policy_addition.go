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

package policyinput

import (
	"errors"
	"fmt"
)

// PolicyAdditionType adds one class from the policy's additions menu to the
// class scope of every change whose lineage contains the subject commit
// (commit:<sha>). It can only add: a class turns on steps the signed policy
// already has. The requester is the signing certificate's identity, never a
// field. Applies at once, needs no approval.
const PolicyAdditionType = "https://testifysec.com/attestations/policy-addition/v0.1"

// PolicyAddition is the policy-addition/v0.1 predicate.
type PolicyAddition struct {
	// Class is one class of the policy's additions menu. A class the menu does
	// not list is inert.
	Class string `json:"class"`
	// Reason is shown to the person and never evaluated.
	Reason  string  `json:"reason,omitempty"`
	Inputs  []Input `json:"inputs,omitempty"`
	Tool    *Tool   `json:"tool,omitempty"`
	Content Content `json:"content"`
}

// Validate checks every field and reports the first problem.
func (p PolicyAddition) Validate() error {
	if p.Class == "" {
		return errors.New("class is missing")
	}
	if err := validateContent(p.Content); err != nil {
		return err
	}
	if err := validateReason(p.Reason, p.Content, true); err != nil {
		return err
	}
	if err := validateInputs(p.Inputs); err != nil {
		return err
	}
	return p.Tool.validate()
}

// ParsePolicyAddition decodes a policy-addition/v0.1 predicate strictly and
// validates it.
func ParsePolicyAddition(raw []byte) (PolicyAddition, error) {
	var p PolicyAddition
	if err := decodeStrict(raw, &p); err != nil {
		return PolicyAddition{}, fmt.Errorf("policy-addition predicate: %w", err)
	}
	if err := p.Validate(); err != nil {
		return PolicyAddition{}, fmt.Errorf("policy-addition predicate: %w", err)
	}
	return p, nil
}
