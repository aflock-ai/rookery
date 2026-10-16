// jade:ring local

// Copyright 2026 The Aflock Authors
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signTokenPlatform stands in for the platform and counts every request and
// every hit on the stored-session exchange (/oauth/sign-token). The exchange
// answers 500 so a control run that reaches it signs nothing.
func signTokenPlatform(t *testing.T) (url string, all, exchange *atomic.Int32) {
	t.Helper()
	all, exchange = &atomic.Int32{}, &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		all.Add(1)
		if r.URL.Path == "/oauth/sign-token" {
			exchange.Add(1)
		}
		http.Error(w, "stub", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, all, exchange
}

// seedHumanBehindExpiredSession is the #12941 machine state (the one
// internal/options/run_binding_agent_test.go seeds): the cilock login session
// has expired, so the human stores fall through to the jctl read-through.
func seedHumanBehindExpiredSession(t *testing.T, platformURL string) {
	t.Helper()
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: platformURL,
		Token:       "expired-human-session",
		Email:       "cole@example.com",
		AuthMode:    auth.AuthModeBrowser,
		ExpiresAt:   time.Now().Add(-24 * time.Hour),
	}))
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".jctl"), 0o700))
	cfg := "contexts:\n  prod:\n    judgeURL: " + platformURL + "\n    token: jctl-human-token\n"
	require.NoError(t, os.WriteFile(filepath.Join(home, ".jctl", "config.yaml"), []byte(cfg), 0o600))
	// Precondition: the human stores really hand back a bearer, so a silent
	// exchange endpoint below means the refusal held, not that nothing resolved.
	cred, err := auth.LookupAny(platformURL)
	require.NoError(t, err)
	require.NotNil(t, cred, "precondition: auth.LookupAny must resolve the jctl token")
	require.Equal(t, "jctl-human-token", cred.Token)
}

func signRefusalAgent(platformURL string) auth.AgentCredential {
	return auth.AgentCredential{
		PlatformURL:       platformURL,
		TenantID:          "t-1",
		AgentID:           "a-1",
		RefreshCredential: agentTestSecret,
		ExpiresAt:         time.Now().Add(time.Hour),
	}
}

// TestSignRefusesWhileAgentEnrolled: with an agent enrolled for the target
// platform, `cilock sign` with no explicit signer refuses before any
// sign-token exchange, whatever it is signing. It must never exchange the
// human's stored session (here the jctl token behind an expired login).
func TestSignRefusesWhileAgentEnrolled(t *testing.T) {
	agents := map[string]func(t *testing.T, u string){
		"active agent":  func(t *testing.T, u string) { require.NoError(t, auth.SaveAgent(signRefusalAgent(u))) },
		"pending agent": func(t *testing.T, u string) { require.NoError(t, auth.SavePendingAgent(signRefusalAgent(u))) },
		"expired agent": func(t *testing.T, u string) {
			a := signRefusalAgent(u)
			a.ExpiresAt = time.Now().Add(-time.Hour)
			require.NoError(t, auth.SaveAgent(a))
		},
		"unreadable agent store": func(t *testing.T, _ string) {
			path, err := auth.AgentStorePath()
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
		},
	}
	// The default --datatype is the policy type, so any input signed under it
	// is classified as a policy. A blob is signed under a non-policy type.
	inputs := map[string][]string{
		"blob":   {`{"hello":"world"}`, "-t", "application/json"},
		"policy": {`{"expires":"2030-01-01T00:00:00Z","steps":{}}`},
	}
	for agentName, seed := range agents {
		for inputName, input := range inputs {
			t.Run(agentName+"/"+inputName, func(t *testing.T) {
				isolateAgentConfig(t)
				platformURL, all, exchange := signTokenPlatform(t)
				seedHumanBehindExpiredSession(t, platformURL)
				seed(t, platformURL)
				in := filepath.Join(t.TempDir(), "in.json")
				require.NoError(t, os.WriteFile(in, []byte(input[0]), 0o600))
				out := in + ".signed"

				cmd := SignCmd()
				cmd.SetArgs(append([]string{"--platform-url", platformURL, "-f", in, "-o", out}, input[1:]...))
				err := cmd.Execute()

				require.Error(t, err)
				assert.Contains(t, err.Error(), "cilock sign --human")
				assert.Zero(t, exchange.Load(), "the human's stored session must never reach /oauth/sign-token")
				assert.Zero(t, all.Load(), "the refusal comes before any platform call")
				assert.NoFileExists(t, out)
			})
		}
	}
}

// TestSignAgentRefusalNamesTheAgent: the refusal says which enrolled agent
// stands in the way, so the operator can tell it from a stale enrollment.
func TestSignAgentRefusalNamesTheAgent(t *testing.T) {
	isolateAgentConfig(t)
	platformURL, _, _ := signTokenPlatform(t)
	require.NoError(t, auth.SaveAgent(signRefusalAgent(platformURL)))
	in := filepath.Join(t.TempDir(), "in.json")
	require.NoError(t, os.WriteFile(in, []byte(`{"hello":"world"}`), 0o600))

	cmd := SignCmd()
	cmd.SetArgs([]string{"--platform-url", platformURL, "-f", in, "-o", in + ".signed", "-t", "application/json"})
	err := cmd.Execute()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "a-1")
	assert.NotContains(t, err.Error(), agentTestSecret)
}

// TestSignWithoutAgentStillExchangesSession is the control: with no agent
// enrolled, `cilock sign` behaves as before and exchanges the stored session.
func TestSignWithoutAgentStillExchangesSession(t *testing.T) {
	isolateAgentConfig(t)
	platformURL, _, exchange := signTokenPlatform(t)
	seedHumanBehindExpiredSession(t, platformURL)
	require.NoError(t, auth.SaveAgent(signRefusalAgent("https://other-platform.example.com")))
	in := filepath.Join(t.TempDir(), "in.json")
	require.NoError(t, os.WriteFile(in, []byte(`{"hello":"world"}`), 0o600))

	cmd := SignCmd()
	cmd.SetArgs([]string{"--platform-url", platformURL, "-f", in, "-o", in + ".signed", "-t", "application/json"})
	_ = cmd.Execute()

	assert.Equal(t, int32(1), exchange.Load(), "no agent for this platform: the stored session is exchanged as before")
}
