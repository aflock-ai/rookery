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

// jade:ring local

package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// docs/design/planned/node-principal-renewal.md section 9 rule 2: a renewed
// node's successor is promoted only when its exchange answers for exactly the
// SPIFFE ID the renewal expects, and the check runs before the promotion, so
// the active slot (and so a restart) never holds a successor that failed it.

const expectedSuccessor = "spiffe://platform.example.com/tenant/t-1/agent/a-new"

func TestRedeemPendingAgentAsPromotesOnlyTheExpectedIdentity(t *testing.T) {
	useV2Store(t)
	var body []byte
	srv := agentExchangeStub(t, expectedSuccessor, &body)
	require.NoError(t, SaveAgent(AgentCredential{PlatformURL: srv.URL, TenantID: "t-1", AgentID: "a-old", RefreshCredential: "old-secret", TrustDomain: "platform.example.com"}))
	require.NoError(t, SavePendingAgent(AgentCredential{PlatformURL: srv.URL, TenantID: "t-1", AgentID: "a-new", RefreshCredential: pendingSecret}))

	id, err := RedeemPendingAgentAs(srv.URL, AgentCredential{TenantID: "t-1", AgentID: "a-new"}, expectedSuccessor)
	require.NoError(t, err)
	assert.Equal(t, expectedSuccessor, id.SPIFFEID)
	got, err := LookupAgentID(srv.URL, "a-new", false)
	require.NoError(t, err)
	require.NotNil(t, got, "redeemed for the expected identity, so promoted")
	p, err := LookupPendingAgent(srv.URL)
	require.NoError(t, err)
	assert.Nil(t, p)
}

// The exchange already refuses another tenant or agent; a foreign trust
// domain on a credential with no pin yet is what only the expected ID
// catches. Every other dimension of the ID is held too.
func TestRedeemPendingAgentAsNeverPromotesAnotherIdentity(t *testing.T) {
	for name, answered := range map[string]string{
		"another trust domain":       "spiffe://elsewhere.example.com/tenant/t-1/agent/a-new",
		"the expected ID is another": expectedSuccessor, // the redemption expects a-other below
	} {
		t.Run(name, func(t *testing.T) {
			useV2Store(t)
			var body []byte
			srv := agentExchangeStub(t, answered, &body)
			require.NoError(t, SaveAgent(AgentCredential{PlatformURL: srv.URL, TenantID: "t-1", AgentID: "a-old", RefreshCredential: "old-secret", TrustDomain: "platform.example.com"}))
			require.NoError(t, SavePendingAgent(AgentCredential{PlatformURL: srv.URL, TenantID: "t-1", AgentID: "a-new", RefreshCredential: pendingSecret}))
			want := expectedSuccessor
			if answered == expectedSuccessor {
				want = "spiffe://platform.example.com/tenant/t-1/agent/a-other"
			}

			_, err := RedeemPendingAgentAs(srv.URL, AgentCredential{TenantID: "t-1", AgentID: "a-new"}, want)
			require.ErrorContains(t, err, "not the expected", "refused by the expected-identity check, not by something else")
			promoted, err := LookupAgentID(srv.URL, "a-new", false)
			require.NoError(t, err)
			assert.Nil(t, promoted, "never in the active slot, so a restart cannot pin it")
			pending, err := LookupAgentID(srv.URL, "a-new", true)
			require.NoError(t, err)
			assert.Nil(t, pending, "and no longer pending either")
			active, err := LookupAgentID(srv.URL, "a-old", false)
			require.NoError(t, err)
			require.NotNil(t, active, "the predecessor still signs")
		})
	}
}

// A pending credential that is not the renewal's (replaced, or absent) is
// neither exchanged nor promoted.
func TestRedeemPendingAgentAsRefusesWhatItWasNotGiven(t *testing.T) {
	useV2Store(t)
	var body []byte
	srv := agentExchangeStub(t, expectedSuccessor, &body)
	_, err := RedeemPendingAgentAs(srv.URL, AgentCredential{TenantID: "t-1", AgentID: "a-new"}, expectedSuccessor)
	require.Error(t, err)
	assert.Empty(t, body, "nothing pending, nothing exchanged")

	require.NoError(t, SavePendingAgent(AgentCredential{PlatformURL: srv.URL, TenantID: "t-2", AgentID: "a-new", RefreshCredential: pendingSecret}))
	_, err = RedeemPendingAgentAs(srv.URL, AgentCredential{TenantID: "t-1", AgentID: "a-new"}, expectedSuccessor)
	require.Error(t, err)
	assert.Empty(t, body, "another tenant's pending credential is not exchanged")
}
