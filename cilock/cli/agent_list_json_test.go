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

package cli

import (
	"bytes"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/require"
)

// TestAgentListJSON: `cilock agent list --json` is one object holding every
// local agent the text lists, active and pending, with its scope always
// present, never a refresh credential, and no platform call (design CLI-4).
func TestAgentListJSON(t *testing.T) {
	isolateAgentConfig(t)
	t.Setenv("APPDATA", t.TempDir())
	var hits atomic.Int64
	platform := countingPlatform(t, &hits)

	list := func() agentListJSON {
		var out bytes.Buffer
		c := AgentListCmd()
		c.SetOut(&out)
		c.SetArgs([]string{"--platform-url", platform.URL, "--json"})
		require.NoError(t, c.Execute())
		require.NotContains(t, out.String(), agentTestSecret)
		var got agentListJSON
		require.NoError(t, json.Unmarshal(out.Bytes(), &got))
		return got
	}

	empty := list()
	require.NotNil(t, empty.Agents, "no agents is an empty list, not an absent one")
	require.Empty(t, empty.Agents)
	require.False(t, empty.PlatformChecked)

	expired := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{PlatformURL: platform.URL, TenantID: "t-1", AgentID: "a-1",
		TrustDomain: "p.example.invalid", RefreshCredential: agentTestSecret, ExpiresAt: expired,
		Scope: &auth.AgentScope{Mode: auth.AgentScopeListed, Repositories: []auth.ScopedRepository{{ID: "42"}}}}))
	require.NoError(t, auth.SavePendingAgent(auth.AgentCredential{PlatformURL: platform.URL, TenantID: "t-1", AgentID: "a-2",
		RefreshCredential: agentTestSecret}))

	got := list()
	require.Len(t, got.Agents, 2)
	byID := map[string]agentListEntry{}
	for _, a := range got.Agents {
		byID[a.AgentID] = a
	}
	require.Equal(t, "active", byID["a-1"].State)
	require.True(t, byID["a-1"].Expired)
	require.True(t, expired.Equal(byID["a-1"].ExpiresAt))
	require.Equal(t, auth.AgentScopeListed, byID["a-1"].Scope.Mode)
	require.Equal(t, []auth.ScopedRepository{{ID: "42"}}, byID["a-1"].Scope.Repositories)
	require.Equal(t, "pending", byID["a-2"].State)
	require.False(t, byID["a-2"].Expired, "no recorded expiry is not expired")
	require.Equal(t, "unknown", byID["a-2"].Scope.Mode)
	require.Zero(t, hits.Load(), "the list never asks the platform")
}
