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
	"fmt"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policyinput"
)

// refuseUnverifiableInput refuses bytes every verifier would refuse: a strict
// policy version it cannot decode, or a malformed policy input statement.
func refuseUnverifiableInput(payloadType string, data []byte) error {
	if err := refuseUndecodableV02Policy(payloadType, data); err != nil {
		return err
	}
	return refuseInvalidPolicyInput(payloadType, data)
}

// refuseInvalidPolicyInput refuses to sign a declared-work, policy-addition or
// policy-exception statement (any version in that namespace) that every
// verifier would refuse: one whose predicate or subjects fail
// policyinput.ParseStatement, one of a version this cilock does not know, or
// one not signed as an in-toto statement. Any other input is not its concern.
func refuseInvalidPolicyInput(payloadType string, data []byte) error {
	if !policyinput.IsPolicyInputStatement(data) {
		return nil
	}
	if payloadType != intoto.PayloadType {
		return fmt.Errorf("refusing to sign: this is an in-toto statement; sign it with --%s %s, not %s",
			datatypeFlag, intoto.PayloadType, payloadType)
	}
	if _, err := policyinput.ParseStatement(data); err != nil {
		return fmt.Errorf("refusing to sign: a verifier would refuse this statement: %w", err)
	}
	return nil
}
