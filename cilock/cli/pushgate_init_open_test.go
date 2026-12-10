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

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

const initTestPolicy = `{"expires":"2030-01-01T00:00:00Z","steps":{}}`

// stubInitPlatform replaces the ceremony with a fake that records what init
// asked for and answers with an identity, the way the platform's delivery does.
func stubInitPlatform(t *testing.T, deliver func(auth.PushgateInitParams) (*auth.DeviceEnrollResult, error)) *auth.PushgateInitParams {
	t.Helper()
	var got auth.PushgateInitParams
	prevInit, prevPin, prevAct := deviceInit, pinEnrollTrust, activateEnrolledAgent
	deviceInit = func(_ context.Context, _ string, p auth.PushgateInitParams, prompt auth.DevicePrompt) (*auth.DeviceEnrollResult, error) {
		got = p
		prompt("ABCD-EFGH", "https://platform.example/auth/pushgate-init", "https://platform.example/auth/pushgate-init?user_code=ABCD-EFGH")
		return deliver(p)
	}
	pinEnrollTrust = func(string, auth.AgentCredential) error { return nil }
	activateEnrolledAgent = func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://platform.example/tenant/t/agent/a"}, nil
	}
	t.Cleanup(func() { deviceInit, pinEnrollTrust, activateEnrolledAgent = prevInit, prevPin, prevAct })
	return &got
}

func runInit(t *testing.T, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(policyFile, []byte(initTestPolicy), 0o600))
	cmd := pushgateInitCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"--repo", "acme/widget", "--policy", policyFile, "--platform-url", "https://platform.example", "--tenant", "11111111-1111-1111-1111-111111111111"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func okDelivery(_ auth.PushgateInitParams) (*auth.DeviceEnrollResult, error) {
	return &auth.DeviceEnrollResult{Cred: &auth.AgentCredential{
		TenantID: "t", AgentID: "a", ExpiresAt: time.Now().Add(time.Hour),
	}}, nil
}

func TestInitWithoutPlanAsksForTheApprovalAndNamesTheKey(t *testing.T) {
	got := stubInitPlatform(t, okDelivery)
	out, err := runInit(t)
	require.NoError(t, err)

	key := strings.Repeat("c", 64)
	raw, err := got.SetupRequest(key)
	require.NoError(t, err)
	var req struct {
		Subject struct {
			PayloadType string `json:"payload_type"`
			Source      string `json:"source"`
		} `json:"subject"`
		Params struct {
			Version string      `json:"version"`
			Grants  []initGrant `json:"grants"`
		} `json:"params"`
		Assignment json.RawMessage `json:"assignment"`
	}
	require.NoError(t, json.Unmarshal(raw, &req))

	// The bytes sent are the bytes hashed into the policy item: one read.
	assert.Equal(t, initTestPolicy, req.Subject.Source)
	sum := sha256.Sum256([]byte(req.Subject.Source))
	var policyItem, agentItem *initGrant
	for i := range req.Params.Grants {
		switch req.Params.Grants[i].Kind {
		case initGrantPublish:
			policyItem = &req.Params.Grants[i]
		case initGrantAgent:
			agentItem = &req.Params.Grants[i]
		}
	}
	require.NotNil(t, policyItem)
	require.NotNil(t, agentItem)
	assert.Equal(t, hex.EncodeToString(sum[:]), policyItem.PolicySHA256)
	assert.Equal(t, key, agentItem.AgentKeySHA256, "the agent item names the key this run enrolls with")
	assert.Equal(t, "v1", req.Params.Version)
	assert.Nil(t, req.Assignment, "the assignment state is the platform's, never this machine's")
	assert.Equal(t, "acme/widget", got.Repo)

	// The person is told where, with what code, and what the page will show.
	assert.Contains(t, out, "ABCD-EFGH")
	assert.Contains(t, out, "connect")
	assert.Contains(t, out, "cannot approve it")
	assert.Contains(t, out, "Approved. Agent principal")
}

func TestInitStopsWhenThePlatformRefusesAndSaysNothingWasApproved(t *testing.T) {
	stubInitPlatform(t, func(auth.PushgateInitParams) (*auth.DeviceEnrollResult, error) {
		return nil, errors.New("the platform refused the setup request: grant_not_available")
	})
	out, err := runInit(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "grant_not_available")
	assert.NotContains(t, out, "Approved.")
}

func TestInitRefusesACleartextPlatformBeforeAnyRequest(t *testing.T) {
	called := false
	stubInitPlatform(t, func(auth.PushgateInitParams) (*auth.DeviceEnrollResult, error) {
		called = true
		return okDelivery(auth.PushgateInitParams{})
	})
	_, err := runInit(t, "--platform-url", "http://platform.example")
	require.Error(t, err)
	assert.False(t, called)
}

func TestInitPlanStillPrintsTheBundleAndAsksNothing(t *testing.T) {
	called := false
	stubInitPlatform(t, func(auth.PushgateInitParams) (*auth.DeviceEnrollResult, error) {
		called = true
		return okDelivery(auth.PushgateInitParams{})
	})
	out, err := runInit(t, "--plan")
	require.NoError(t, err)
	assert.False(t, called)
	assert.Contains(t, out, "Needs approval")
}
