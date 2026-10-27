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

//go:build linux

package nodesetup

import (
	"context"
	"errors"
	"fmt"
)

// RegistrationLive is the self-read's answer for a live registration
// (nodestatus.StateLive).
const RegistrationLive = "live"

// NodeState is what the platform said about this node before step 4
// (docs/design/planned/node-approval-device-flow.md section 8a).
type NodeState struct {
	// Recorded is node.json naming a registration in this tenant. It only
	// says what to ask about; it never answers anything itself.
	Recorded bool
	// Registration is the platform's answer for it, signed inside this TPM
	// by the node key node.json names: RegistrationLive, or the state that
	// is not (revoked, expired, pending, or differs for another tenant, key
	// or gitoid). The platform answers live only while the EK's approval is
	// neither revoked nor deleted.
	Registration string
	Gitoid       string
	// PrincipalLive is the node's own store holding one principal in this
	// tenant that the platform accepted in a credential exchange.
	PrincipalLive bool
	PrincipalID   string
	PrincipalWhy  string // why it is not live, for the refusal
}

// Verifier reads NodeState. An error is "could not read", never "not
// approved".
type Verifier func(ctx context.Context, d Defaults) (NodeState, error)

// alreadyApproved is step 4's first question (section 8a). True means this
// node's registration is live and its principal accepted, so steps 4 and 5
// are skipped and nothing is opened. False means nothing is recorded in this
// tenant, so the ceremony runs, or resumes, as for a fresh node. Every other
// answer refuses before a code is shown: a new approval cannot commit while
// this EK's approval is live, and a read that failed is never "not approved".
func alreadyApproved(env Env, d Defaults) (bool, error) {
	if env.Verify == nil {
		return false, errors.New("could not verify this node's approval: setup has no way to read it, so nothing was opened")
	}
	st, err := env.Verify(env.Ctx, d)
	if err != nil {
		return false, fmt.Errorf("could not verify this node's approval, so nothing was opened: %w", err)
	}
	if !st.Recorded {
		return false, nil
	}
	tenant := tenantLabel(d)
	if st.Registration != RegistrationLive {
		if st.Registration == "" {
			st.Registration = "unanswered"
		}
		return false, fmt.Errorf("this node's registration %s in tenant %s is %s, so nothing was opened. "+
			"Check it with cilock node status; a registration that is not live needs its approval revoked before this TPM can be approved again",
			st.Gitoid, tenant, st.Registration)
	}
	if !st.PrincipalLive {
		why := st.PrincipalWhy
		if st.PrincipalID != "" {
			why = "agent principal " + st.PrincipalID + ": " + why
		}
		return false, fmt.Errorf("this node's registration %s in tenant %s is live, but its agent principal is not (%s). "+
			"A new approval cannot commit while this TPM's approval is live, so nothing was opened. "+
			"Renew the principal by node-key proof, or revoke the approval, then run cilock node setup again", st.Gitoid, tenant, why)
	}
	say(env.Out, "  ok   already approved: registration %s live in %s, agent principal %s accepted by the platform\n", st.Gitoid, tenant, st.PrincipalID)
	return true, nil
}
