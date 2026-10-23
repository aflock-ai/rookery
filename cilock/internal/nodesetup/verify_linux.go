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

import "context"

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
