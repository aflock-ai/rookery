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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/workspaceremote"
)

// A --remote run asks as the enrolled agent with a compute bearer; with no
// agent it asks with the person's login, and with neither it is refused.
func TestRemoteAskerIsTheEnrolledAgentFirst(t *testing.T) {
	const platform = "https://platform.example.test"
	isolateAgentConfig(t)
	_, _, _, err := remoteAsker(platform)
	require.ErrorContains(t, err, "not logged in", "no agent and no login is refused")

	saveTestAgent(t, platform, time.Now().Add(time.Hour))
	origin, bearer, tenant, err := remoteAsker(platform)
	require.NoError(t, err)
	require.Equal(t, platform, origin)
	require.Equal(t, "t-1", tenant)
	cb, ok := bearer.(*workspaceremote.ComputeBearer)
	require.True(t, ok, "the agent asks with a compute bearer, got %T", bearer)
	require.Equal(t, "a-1", cb.AgentID)

	isolateAgentConfig(t)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{PlatformURL: platform, TenantID: "t-1", AgentID: "a-2",
		CredentialKind: auth.CredentialKindDeviceKey, DeviceKeyThumbprint: "x", ExpiresAt: time.Now().Add(time.Hour)}))
	_, _, _, err = remoteAsker(platform)
	require.ErrorContains(t, err, "holds no refresh credential")
}
