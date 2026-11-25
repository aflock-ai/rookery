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
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// A person on a machine with an enrolled agent had no way to say "I am the
// human, run my ceremony": publish always took the agent path, and with the
// platform's agent door off it ended "hand this step to your human" with the
// human already at the keyboard (docs/design/planned/policy-terminal-ux.md,
// friction 1). --as-human is that statement, and a sign-in the person approves
// now is its proof: a terminal is not one, since an agent can allocate a
// pseudoterminal, and the stored login is never read on this path.

// runHumanPublish runs publish with signIn standing in for the browser
// sign-in; nil means the person never approved it.
func runHumanPublish(t *testing.T, platform string, signIn *auth.Credential, extra ...string) (string, error) {
	t.Helper()
	orig := publishHumanSignIn
	publishHumanSignIn = func(string) (*auth.Credential, error) {
		if signIn == nil {
			return nil, errors.New("login timed out after 5 minutes")
		}
		return signIn, nil
	}
	t.Cleanup(func() { publishHumanSignIn = orig })
	src := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(src, []byte(`{"expires":"2030-01-01T00:00:00Z","steps":{"build":{"name":"build"}}}`), 0o600))
	cmd := PolicyPublishCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"-f", src, "-d", "gates", "-t", "v1", "--platform-url", platform}, extra...))
	err := cmd.Execute()
	return out.String(), err
}

func TestPolicyPublish_AsHumanRunsTheHumanCeremonyOnAFreshSignInBesideAnEnrolledAgent(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	enrollPublishAgent(t, p.URL, false)
	stubSessionKeepHome(t, p.URL)

	out, err := runHumanPublish(t, p.URL, &auth.Credential{PlatformURL: p.URL, Token: "fresh-sign-in", TenantID: "tenant-9"}, "--as-human")
	// The fixture answers the device flow 404, so the run ends there: it got
	// as far as asking for the person's approval of the exact digest.
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404")
	assert.Zero(t, p.doorHits, "--as-human never asks with the agent's credential")
	assert.Zero(t, p.opens)
	assert.Equal(t, "Bearer fresh-sign-in", p.hydrateAuth, "the sign-in approved now hydrates, never the stored login")
	assert.Positive(t, p.deviceHits, "the person's device approval is requested")
	assert.Contains(t, out, "not as the enrolled agent a-1")
	assert.NotContains(t, out, agentTestSecret)
	assert.NotContains(t, out, "human-session-token")
}

func TestPolicyPublish_AsHumanWithoutAnApprovedSignInSendsNothing(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	enrollPublishAgent(t, p.URL, false)
	stubSessionKeepHome(t, p.URL) // present, and still never used

	for name, signIn := range map[string]*auth.Credential{
		"not approved": nil,
		"no tenant":    {PlatformURL: p.URL, Token: "fresh-sign-in"},
		"no token":     {PlatformURL: p.URL, TenantID: "tenant-9"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runHumanPublish(t, p.URL, signIn, "--as-human")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--as-human")
			assert.Zero(t, p.doorHits)
			assert.Empty(t, p.hydrateAuth, "nothing reaches the platform without the person's approval")
			assert.Zero(t, p.deviceHits)
		})
	}
}

func TestPolicyPublish_AsHumanReadsTheFileBeforeAskingForASignIn(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	asked := false
	orig := publishHumanSignIn
	publishHumanSignIn = func(string) (*auth.Credential, error) { asked = true; return nil, errors.New("unreachable") }
	t.Cleanup(func() { publishHumanSignIn = orig })
	cmd := PolicyPublishCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-f", filepath.Join(t.TempDir(), "missing.json"), "-d", "gates", "-t", "v1", "--platform-url", p.URL, "--as-human"})
	require.Error(t, cmd.Execute())
	assert.False(t, asked, "a typo in -f must not cost the person a sign-in")
}

func TestPolicyPublish_AMissingFlagStillPrintsUsage(t *testing.T) {
	cmd := PolicyPublishCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-d", "gates", "-t", "v1"})
	require.Error(t, cmd.Execute())
	assert.Contains(t, out.String(), "Usage:")
}

func TestPolicyPublish_AClosedAgentDoorNamesTheHumanCommandAndPrintsNoUsage(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	p.doorStatus = http.StatusNotFound
	enrollPublishAgent(t, p.URL, false)
	stubSessionKeepHome(t, p.URL)

	out, err := runHumanPublish(t, p.URL, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--as-human", "the person reading this needs the command that works")
	assert.Zero(t, p.deviceHits, "the agent path still never falls back to the login")
	assert.NotContains(t, out, "Usage:", "a runtime refusal is not a usage error")
}
