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

package auth

import (
	"fmt"
)

// RedeemPendingAgentAs redeems the pending credential expected names, like
// ActivateEnrolledAgent, but promotes it to the active slot only when the
// exchange answered for exactly spiffeID: the identity a node-key renewal
// expects its successor to have (docs/design/planned/node-principal-renewal.md
// section 9 rule 2). The comparison runs before the promotion, so the active
// slot, and so a restart, never holds a successor that failed it. On a
// mismatch the pending credential is deleted and nothing is promoted; the
// active credential is untouched in every case but success.
func RedeemPendingAgentAs(platformURL string, expected AgentCredential, spiffeID string) (AgentSigningIdentity, error) {
	cred, err := LookupAgentID(platformURL, expected.AgentID, true)
	if err != nil {
		return AgentSigningIdentity{}, err
	}
	if cred == nil || cred.TenantID != expected.TenantID || cred.AgentID != expected.AgentID {
		return AgentSigningIdentity{}, fmt.Errorf("no pending agent credential for %s / tenant %s, agent %s to redeem; nothing was exchanged",
			NormalizeURL(platformURL), expected.TenantID, expected.AgentID)
	}
	id, err := ExchangeAgentCredential(platformURL, *cred)
	if err != nil {
		if IsAgentCredentialRejected(err) {
			_, _ = DeletePendingAgentIf(*cred) // the platform's own refusal: it can never redeem
		}
		return AgentSigningIdentity{}, err
	}
	if id.SPIFFEID != spiffeID {
		_, delErr := DeletePendingAgentIf(*cred)
		return AgentSigningIdentity{}, fmt.Errorf("the redeemed credential answered for %s, not the expected %s; it was not promoted%s",
			id.SPIFFEID, spiffeID, deleteNote(delErr))
	}
	if err := PromotePendingAgentIf(*cred); err != nil {
		return AgentSigningIdentity{}, err
	}
	return id, nil
}

func deleteNote(err error) string {
	if err == nil {
		return " and was discarded"
	}
	return fmt.Sprintf(", and could not be discarded: %v", err)
}
