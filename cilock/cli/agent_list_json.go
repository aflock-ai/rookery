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
	"io"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// agentListJSON is `cilock agent list --json` (design CLI-4): the same local
// records the text lists, one object. Like agent status it is an explicit
// projection, so a field added to the credential store never becomes output,
// and no bearer or refresh credential is ever in it.
type agentListJSON struct {
	PlatformURL string `json:"platform_url"`
	// PlatformChecked is always false: the list reads local records only, so
	// a principal revoked on the platform still appears.
	PlatformChecked bool             `json:"platform_checked"`
	Agents          []agentListEntry `json:"agents"`
}

type agentListEntry struct {
	AgentID  string `json:"agent_id"`
	TenantID string `json:"tenant_id"`
	// State is "active" or "pending" (delivered, not yet redeemed).
	State     string    `json:"state"`
	Expired   bool      `json:"expired"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// Scope is always emitted; "unknown" when nothing was recorded.
	Scope agentStatusScope `json:"scope"`
}

func newAgentListEntry(c auth.AgentCredential, pending bool, now time.Time) agentListEntry {
	state := "active"
	if pending {
		state = "pending"
	}
	return agentListEntry{AgentID: c.AgentID, TenantID: c.TenantID, State: state,
		Expired: c.Expired(now), ExpiresAt: c.ExpiresAt, Scope: projectAgentScope(&c)}
}

func writeAgentListJSON(out io.Writer, platformURL string, agents []agentListEntry) error {
	if agents == nil {
		agents = []agentListEntry{}
	}
	return writeJSON(out, agentListJSON{PlatformURL: auth.NormalizeURL(platformURL), Agents: agents})
}
