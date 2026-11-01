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
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// humanMachine stores what a Mac with an enrolled agent holds: a `cilock
// login` session and an agent credential for the same platform. The platform
// counts every request, so a test can prove nothing exchanged either
// credential for a signing token.
func humanMachine(t *testing.T, withSession bool) (platformURL string, hits *atomic.Int32) {
	t.Helper()
	isolateAgentConfig(t)
	hits = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("--human must not call the platform while resolving options; got %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected", http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	if withSession {
		require.NoError(t, auth.Save(auth.Credential{
			PlatformURL: srv.URL,
			Token:       "stored-human-session",
			Email:       "cole@example.com",
			AuthMode:    auth.AuthModeBrowser,
			ExpiresAt:   time.Now().Add(time.Hour),
		}))
	}
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL:       srv.URL,
		TenantID:          "t-1",
		AgentID:           "a-1",
		RefreshCredential: agentTestSecret,
	}))
	return srv.URL, hits
}

func resolveHumanRun(t *testing.T, args ...string) (*cobra.Command, *options.RunOptions) {
	t.Helper()
	cmd := &cobra.Command{Use: "attest"}
	ro := &options.RunOptions{}
	ro.AddFlags(cmd)
	require.NoError(t, cmd.ParseFlags(args))
	ro.ResolvePlatformDefaults(cmd)
	return cmd, ro
}

// The decision of 2026-11-01: on a machine with an enrolled agent, `attest
// --human` signs as the person who logs in through the browser. The agent
// credential is never exchanged, the stored session is never exchanged for a
// signing token, and the stored session only authenticates the upload.
func TestAttestHumanSignsInTheBrowserNeverAsTheAgent(t *testing.T) {
	platformURL, hits := humanMachine(t, true)
	cmd, ro := resolveHumanRun(t, "--platform-url", platformURL, "--human")

	require.NoError(t, ro.AgentIdentityError())
	assert.Empty(t, ro.ResolvedAgentPrincipal(), "no agent principal may sign a --human run")
	assert.Equal(t, platformURL+"/fulcio", cmd.Flags().Lookup("signer-fulcio-url").Value.String())
	assert.Equal(t, platformURL+"/fulcio/oidc", cmd.Flags().Lookup("signer-fulcio-oidc-issuer").Value.String(),
		"the interactive issuer is what makes the signer open the browser")
	assert.Equal(t, "sigstore", cmd.Flags().Lookup("signer-fulcio-oidc-client-id").Value.String())
	assert.Empty(t, cmd.Flags().Lookup("signer-fulcio-token").Value.String(),
		"neither the agent token nor an exchanged session token may reach the signer")
	assert.Nil(t, ro.FulcioTokenRefresher(), "nothing stored was exchanged, so nothing can be re-exchanged")
	assert.Equal(t, []string{platformURL + "/api/v1/timestamp"}, ro.TimestampServers)
	assert.Empty(t, ro.ResolvedSignerEmail(), "the browser login names the signer, not the stored session")
	assert.True(t, ro.ArchivistaOptions.Enable, "the evidence is uploaded by default")
	assert.Contains(t, ro.ArchivistaOptions.Headers, "Authorization: Bearer stored-human-session",
		"the stored session may upload evidence and nothing else")
	assert.Nil(t, ro.ArchivistaOptions.AuthTokenSource, "the agent's upload token is not the human's to spend")
	assert.Zero(t, hits.Load())
}

// Control: the same machine without --human signs as the agent, exactly as
// before this flag existed.
func TestAttestWithoutHumanStillSignsAsTheAgent(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: platform.URL, Token: "stored-human-session", Email: "cole@example.com",
		AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour),
	}))
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL: platform.URL, TenantID: "t-1", AgentID: "a-1", RefreshCredential: agentTestSecret,
	}))
	cmd, ro := resolveHumanRun(t, "--platform-url", platform.URL)

	require.NoError(t, ro.AgentIdentityError())
	assert.Equal(t, agentTestSPIFFEID, ro.ResolvedAgentPrincipal())
	assert.False(t, cmd.Flags().Changed("signer-fulcio-oidc-issuer"))
	assert.NotContains(t, ro.ArchivistaOptions.Headers, "Authorization: Bearer stored-human-session")
}

// With no login session there is nothing to upload as the person, and the
// agent's bearer is not theirs. Refuse before the browser opens rather than
// sign and then fail the upload with a 401.
func TestAttestHumanUploadWithoutASessionIsRefused(t *testing.T) {
	platformURL, _ := humanMachine(t, false)
	_, ro := resolveHumanRun(t, "--platform-url", platformURL, "--human", "--enable-archivista")
	err := ro.AgentIdentityError()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cilock login")

	_, ro = resolveHumanRun(t, "--platform-url", platformURL, "--human")
	require.NoError(t, ro.AgentIdentityError(), "sign-only, nothing to upload, nothing to refuse")
	assert.False(t, ro.ArchivistaOptions.Enable)
	assert.Empty(t, ro.ResolvedAgentPrincipal())
}

func TestAttestAndRunHumanRefuseAConflictingSigner(t *testing.T) {
	for name, args := range map[string][]string{
		"file key":     {"--human", "-k", "/tmp/k.pem"},
		"offline":      {"--human", "--offline"},
		"fulcio token": {"--human", "--signer-fulcio-token", "tok"},
		"fulcio url":   {"--human", "--signer-fulcio-url", "https://fulcio.example.com"},
		"no platform":  {"--human", "--platform-url", ""},
	} {
		for verb, newCmd := range map[string]func() *cobra.Command{"attest": AttestCmd, "run": RunCmd} {
			t.Run(verb+"/"+name, func(t *testing.T) {
				platformURL, _ := humanMachine(t, true)
				out := filepath.Join(t.TempDir(), "att.json")
				cmd := newCmd()
				full := append([]string{"--platform-url", platformURL, "-o", out}, args...)
				if verb == "run" {
					full = append(full, "--", "true")
				}
				cmd.SetArgs(full)
				err := cmd.Execute()
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--human")
				assert.NoFileExists(t, out, "the refusal must come before anything is signed")
			})
		}
	}
}
