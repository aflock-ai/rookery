// jade:ring local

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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The same vector as judge-api's TestAgentNodeBindingDigestGoldenVector; a
// change on one side without the other refuses every device-bound binding.
func TestAgentNodeBindingDigestGoldenVector(t *testing.T) {
	assert.Equal(t, "sha256:2e291504eca7a29a120b4d882912b3afcf0ad8ee521867dc45a0921f0bf0a191",
		AgentNodeBindingDigest("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"))
}

// bindingPlatform answers the binding door and the agent nonce door, and keeps
// the last binding request it saw.
type bindingPlatform struct {
	srv    *httptest.Server
	status int
	got    map[string]string
	hits   int
}

func newBindingPlatform(t *testing.T) *bindingPlatform {
	p := &bindingPlatform{status: http.StatusOK}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case agentExchangeNoncePath:
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "agent-nonce", "ttl_seconds": 60})
		case AgentNodeBindingPath:
			p.hits++
			p.got = map[string]string{}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&p.got))
			if p.status != http.StatusOK {
				w.WriteHeader(p.status)
				// A server that echoes what it was sent: redaction must hide it.
				_, _ = w.Write([]byte(`{"error":"agent_credential_rejected","echo":"` + p.got["refresh_credential"] + `"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(NodeBinding{AgentID: p.got["agent_id"], NodeApprovalID: "44444444-4444-4444-8444-444444444444", BoundAt: "2026-12-07T01:00:00Z"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func voucherFor(c AgentCredential) NodeVoucher {
	return NodeVoucher{TenantID: c.TenantID, RegistrationID: "33333333-3333-4333-8333-333333333333", AgentID: c.AgentID, NodeNonce: "node-nonce", NodeProof: "a.b.c"}
}

func TestBindAgentToNode_BearerPresentsBothProofsAndAnswers(t *testing.T) {
	isolateConfig(t)
	p := newBindingPlatform(t)
	cred := deviceCred(p.srv.URL, "")
	cred.CredentialKind, cred.RefreshCredential = "", "secret-refresh-credential"

	got, err := BindAgentToNode(p.srv.URL, cred, voucherFor(cred))
	require.NoError(t, err)
	assert.Equal(t, cred.AgentID, got.AgentID)
	assert.Equal(t, "secret-refresh-credential", p.got["refresh_credential"])
	assert.Equal(t, "node-nonce", p.got["node_nonce"])
	assert.Equal(t, "a.b.c", p.got["node_proof"])
	assert.NotContains(t, p.got, "proof", "a bearer sends no device proof")
}

func TestBindAgentToNode_DeviceKeySignsTheBindingDigestForThisDoor(t *testing.T) {
	isolateConfig(t)
	key, thumb := newTestDeviceKey(t)
	closes := useDeviceKey(t, key, nil)
	p := newBindingPlatform(t)
	cred := deviceCred(p.srv.URL, thumb)

	_, err := BindAgentToNode(p.srv.URL, cred, voucherFor(cred))
	require.NoError(t, err)
	assert.Equal(t, 1, *closes, "the key is released")
	assert.NotContains(t, p.got, "refresh_credential")
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(p.got["proof"], ".")[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	assert.Equal(t, p.srv.URL+AgentNodeBindingPath, claims["htu"])
	assert.Equal(t, "agent-nonce", claims["nonce"])
	assert.Equal(t, AgentNodeBindingDigest(cred.TenantID, cred.AgentID, voucherFor(cred).RegistrationID), claims["digest"])
	assert.Equal(t, "agent-nonce", p.got["nonce"])
}

func TestBindAgentToNode_RefusesWithoutAskingThePlatform(t *testing.T) {
	isolateConfig(t)
	p := newBindingPlatform(t)
	cred := deviceCred(p.srv.URL, "")
	cred.CredentialKind, cred.RefreshCredential = "", "secret"

	other := voucherFor(cred)
	other.AgentID = "99999999-9999-4999-8999-999999999999"
	_, err := BindAgentToNode(p.srv.URL, cred, other)
	require.ErrorContains(t, err, "names agent 99999999")

	foreign := voucherFor(cred)
	foreign.TenantID = "88888888-8888-4888-8888-888888888888"
	_, err = BindAgentToNode(p.srv.URL, cred, foreign)
	require.ErrorContains(t, err, "of tenant 88888888")

	empty := voucherFor(cred)
	empty.NodeProof = ""
	_, err = BindAgentToNode(p.srv.URL, cred, empty)
	require.Error(t, err)

	wl := cred
	wl.CredentialKind = CredentialKindWorkload
	_, err = BindAgentToNode(p.srv.URL, wl, voucherFor(wl))
	require.ErrorContains(t, err, "workload agent")
	assert.Zero(t, p.hits)
}

func TestBindAgentToNode_AnythingButTheAgentsBindingIsNotBound(t *testing.T) {
	isolateConfig(t)
	p := newBindingPlatform(t)
	cred := deviceCred(p.srv.URL, "")
	cred.CredentialKind, cred.RefreshCredential = "", "secret-refresh-credential"

	p.status = http.StatusUnauthorized
	_, err := BindAgentToNode(p.srv.URL, cred, voucherFor(cred))
	require.ErrorContains(t, err, "HTTP 401")
	assert.NotContains(t, err.Error(), "secret-refresh-credential")
	assert.Contains(t, err.Error(), "agent_credential_rejected", "the refusal itself is shown")

	// A 200 that names another agent is not this agent's binding.
	lying := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(NodeBinding{AgentID: "99999999-9999-4999-8999-999999999999", NodeApprovalID: "x"})
	}))
	defer lying.Close()
	lyingCred := deviceCred(lying.URL, "")
	lyingCred.CredentialKind, lyingCred.RefreshCredential = "", "secret-refresh-credential"
	_, err = BindAgentToNode(lying.URL, lyingCred, voucherFor(lyingCred))
	require.ErrorContains(t, err, "nothing is shown as bound")

	// A 200 with no time is not a binding either.
	noTime := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(NodeBinding{AgentID: lyingCred.AgentID, NodeApprovalID: "x"})
	}))
	defer noTime.Close()
	timeless := deviceCred(noTime.URL, "")
	timeless.CredentialKind, timeless.RefreshCredential = "", "secret-refresh-credential"
	_, err = BindAgentToNode(noTime.URL, timeless, voucherFor(timeless))
	require.ErrorContains(t, err, "nothing is shown as bound")
}

func TestBindAgentToNode_NeverSendsTheCredentialToAnotherPlatform(t *testing.T) {
	isolateConfig(t)
	p := newBindingPlatform(t)
	other := newBindingPlatform(t)
	cred := deviceCred(p.srv.URL, "")
	cred.CredentialKind, cred.RefreshCredential = "", "secret-refresh-credential"

	_, err := BindAgentToNode(other.srv.URL, cred, voucherFor(cred))
	require.ErrorContains(t, err, "its credential is not sent there")
	assert.Zero(t, other.hits)
	assert.Zero(t, p.hits)
}
