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
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// PolicyExceptionType waives one policy step for one change. Subjects:
// change:<id>, whose digest binds {repo, head, tree, base}, and
// request:<uuidv5>, the agent's signed request. A person signs it at aal2. It
// counts only for a step whose policy declares a waiver, only from a signer
// that waiver names, only for this exact head, tree and base, and only before
// the earlier of Expires and the signing time plus the waiver's maxTtl.
const PolicyExceptionType = "https://testifysec.com/attestations/policy-exception/v0.1"

// PolicyException is the policy-exception/v0.1 predicate.
type PolicyException struct {
	Repo string `json:"repo"`
	Head string `json:"head"`
	Tree string `json:"tree"`
	Base string `json:"base"`
	// Step is the one step waived.
	Step string `json:"step"`
	// Finding is shown to the approver; v0.1 waives the whole step.
	Finding string `json:"finding,omitempty"`
	// Policy is the digest of the policy release the waiver was granted under.
	Policy  Digest    `json:"policy,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	Expires time.Time `json:"expires"`
	Inputs  []Input   `json:"inputs,omitempty"`
	Content Content   `json:"content"`
}

// Validate checks every field and reports the first problem.
func (p PolicyException) Validate() error {
	switch {
	case !printablePattern.MatchString(p.Repo):
		return fmt.Errorf("repo %q is empty or not printable ASCII without quotes or backslashes", p.Repo)
	case !commitPattern.MatchString(p.Head):
		return fmt.Errorf("head %q is not a full lowercase sha1 commit id", p.Head)
	case !commitPattern.MatchString(p.Tree):
		return fmt.Errorf("tree %q is not a full lowercase sha1 tree id", p.Tree)
	case !commitPattern.MatchString(p.Base):
		return fmt.Errorf("base %q is not a full lowercase sha1 commit id", p.Base)
	case p.Step == "":
		return errors.New("step is missing")
	}
	if p.Policy != nil {
		if err := p.Policy.validate(); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	if err := validateContent(p.Content); err != nil {
		return err
	}
	if err := validateReason(p.Reason, p.Content, false); err != nil {
		return err
	}
	return validateInputs(p.Inputs)
}

// ParsePolicyException decodes a policy-exception/v0.1 predicate strictly and
// validates it. A missing expires is refused here; Validate alone cannot tell
// a missing time from the zero time.
func ParsePolicyException(raw []byte) (PolicyException, error) {
	var p PolicyException
	if err := decodeStrict(raw, &p, "expires"); err != nil {
		return PolicyException{}, fmt.Errorf("policy-exception predicate: %w", err)
	}
	var spelled struct {
		Expires string `json:"expires"`
	}
	if err := json.Unmarshal(raw, &spelled); err != nil || !timePattern.MatchString(spelled.Expires) {
		return PolicyException{}, fmt.Errorf("policy-exception predicate: expires %q is not RFC 3339 as the schema spells it", spelled.Expires)
	}
	if err := p.Validate(); err != nil {
		return PolicyException{}, fmt.Errorf("policy-exception predicate: %w", err)
	}
	return p, nil
}
