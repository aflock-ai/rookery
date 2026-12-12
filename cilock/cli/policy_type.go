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
	"strings"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/spf13/cobra"
)

// datatypeFlag is the flag `cilock sign`, `policy draft` and `policy publish`
// take the policy payload type from.
const datatypeFlag = "datatype"

// resolvePolicyPayloadType picks the payload type a policy document is signed
// or hydrated under. A document with no step declaring about keeps datatype,
// whatever it is, so a v0.1 policy is handled exactly as before. A document
// that declares about gets policy v0.2 when the caller left the type to
// cilock (explicit false). An explicit v0.1 type on such a document is
// refused before anything is sent or signed: it would produce a policy the
// verifier refuses on every run.
func resolvePolicyPayloadType(explicit bool, datatype string, document []byte) (string, error) {
	if pushed := policy.StepsDeclaringPusher(document); len(pushed) > 0 {
		return resolvePusherPayloadType(explicit, datatype, pushed)
	}
	if waived := policy.StepsDeclaringWaiver(document); len(waived) > 0 {
		if !explicit {
			return policy.PolicyPredicateV04, nil
		}
		if datatype != policy.PolicyPredicateV04 && datatype != policy.PolicyPredicateV05 {
			return "", fmt.Errorf("waiver-needs-policy-v0.4: %s declare a waiver or additions, which a %s policy cannot carry; "+
				"drop --%s so cilock signs it as %s", strings.Join(waived, ", "), datatype, datatypeFlag, policy.PolicyPredicateV04)
		}
		return datatype, nil
	}
	if scoped := policy.StepsDeclaringAppliesTo(document); len(scoped) > 0 {
		if !explicit {
			return policy.PolicyPredicateV03, nil
		}
		if datatype != policy.PolicyPredicateV03 && datatype != policy.PolicyPredicateV04 && datatype != policy.PolicyPredicateV05 {
			return "", fmt.Errorf("applies-to-needs-policy-v0.3: step(s) %s declare appliesTo, which a %s policy cannot carry; "+
				"drop --%s so cilock signs it as %s", strings.Join(scoped, ", "), datatype, datatypeFlag, policy.PolicyPredicateV03)
		}
		return datatype, nil
	}
	steps := policy.StepsDeclaringAbout(document)
	if len(steps) == 0 {
		return datatype, nil
	}
	if !explicit {
		return policy.PolicyPredicateV02, nil
	}
	if policy.IsPolicyV01Type(datatype) {
		return "", fmt.Errorf("about-needs-policy-v0.2: step(s) %s declare about, which a %s policy cannot carry; "+
			"drop --%s so cilock signs it as %s", strings.Join(steps, ", "), datatype, datatypeFlag, policy.PolicyPredicateV02)
	}
	return datatype, nil
}

// resolvePusherPayloadType is the payload type of a document whose steps or
// externals (pushed) declare a pusher condition: v0.5, the only type that
// carries one.
func resolvePusherPayloadType(explicit bool, datatype string, pushed []string) (string, error) {
	if !explicit {
		return policy.PolicyPredicateV05, nil
	}
	if datatype != policy.PolicyPredicateV05 {
		return "", fmt.Errorf("pusher-needs-policy-v0.5: %s declare appliesTo.pusher or unlessPusher, which a %s policy cannot carry; "+
			"drop --%s so cilock signs it as %s", strings.Join(pushed, ", "), datatype, datatypeFlag, policy.PolicyPredicateV05)
	}
	return datatype, nil
}

// refuseUndecodableV02Policy refuses to sign bytes as policy v0.2 when the
// verifier's decoder would refuse them. Every verify decodes a v0.2 policy
// strictly (policy.DecodePolicyEnvelope), so a member the Policy type does
// not know would make the signed policy fail on every run. Other types are
// not checked here: v0.1 decodes leniently, and cilock sign also signs data
// that is not a policy.
func refuseUndecodableV02Policy(payloadType string, data []byte) error {
	if payloadType != policy.PolicyPredicateV02 && payloadType != policy.PolicyPredicateV03 &&
		payloadType != policy.PolicyPredicateV04 && payloadType != policy.PolicyPredicateV05 {
		return nil
	}
	p, err := policy.DecodePolicyEnvelope(payloadType, data)
	if err == nil {
		err = p.CheckWaivers()
	}
	if err == nil {
		err = p.CheckPusherConditions()
	}
	if err != nil {
		return fmt.Errorf("refusing to sign: every verifier decodes a %s policy strictly and would refuse this one: %w",
			payloadType, err)
	}
	return nil
}

// readTypedPolicySource reads a hand-authored policy source and resolves the
// payload type it is hydrated, approved and signed under (draft and publish).
func readTypedPolicySource(cmd *cobra.Command, file, datatype string) (string, string, error) {
	source, err := readPolicySource(file)
	if err != nil {
		return "", "", err
	}
	resolved, err := resolvePolicyPayloadType(cmd.Flags().Changed(datatypeFlag), datatype, []byte(source))
	if err != nil {
		return "", "", err
	}
	return source, resolved, nil
}
