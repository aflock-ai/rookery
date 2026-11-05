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
	"testing"

	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	browserWaitFlag = "signer-fulcio-oidc-browser-wait"
	loginHintFlag   = "signer-fulcio-oidc-login-hint"
)

// --human waits for the browser sign-in as long as the platform holds the
// login through the passkey step-up, with no out-of-band fallback; only
// --human-signer sends a login_hint.
func TestAttestHumanWaitsForTheBrowserAsLongAsTheIssuerHoldsTheLogin(t *testing.T) {
	platformURL, _ := humanMachine(t, true)
	cmd, ro := resolveHumanRun(t, "--platform-url", platformURL, "--human")
	require.NoError(t, ro.AgentIdentityError())
	assert.Equal(t, fulciosigner.HumanBrowserLoginWait.String(), cmd.Flags().Lookup(browserWaitFlag).Value.String())
	assert.Empty(t, cmd.Flags().Lookup(loginHintFlag).Value.String())

	cmd, ro = resolveHumanRun(t, "--platform-url", platformURL, "--human", "--human-signer", "approver@example.com")
	require.NoError(t, ro.AgentIdentityError())
	assert.Equal(t, "approver@example.com", cmd.Flags().Lookup(loginHintFlag).Value.String())
}

// --human-signer names who must sign the browser login; without --human there
// is no browser login to name them in.
func TestAttestHumanSignerWithoutHumanIsRefused(t *testing.T) {
	platformURL, _ := humanMachine(t, true)
	_, ro := resolveHumanRun(t, "--platform-url", platformURL, "--human-signer", "approver@example.com")
	err := ro.AgentIdentityError()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--human-signer")
	assert.Contains(t, err.Error(), "--human")
}

// Other interactive callers (an explicit --signer-fulcio-oidc-issuer without
// --human) keep sigstore's flow: no browser wait is set.
func TestAttestWithoutHumanLeavesTheBrowserWaitUnset(t *testing.T) {
	platformURL, _ := humanMachine(t, true)
	cmd, _ := resolveHumanRun(t, "--platform-url", platformURL, "--signer-fulcio-oidc-issuer", platformURL+"/fulcio/oidc")
	assert.False(t, cmd.Flags().Changed(browserWaitFlag))
	assert.Equal(t, "0s", cmd.Flags().Lookup(browserWaitFlag).Value.String())
}

func TestSignHumanSignerReachesTheLoginHint(t *testing.T) {
	policyPath := signHumanEnrollAgent(t)
	cmd, so := newSignCmd()
	require.NoError(t, cmd.ParseFlags([]string{"--platform-url", signHumanPlatform, "--human", "--human-signer", "approver@example.com", "-f", policyPath}))
	require.NoError(t, selectHumanBrowserSigner(cmd, so))
	assert.Equal(t, "approver@example.com", cmd.Flags().Lookup(loginHintFlag).Value.String())
	assert.Equal(t, fulciosigner.HumanBrowserLoginWait.String(), cmd.Flags().Lookup(browserWaitFlag).Value.String())

	cmd, so = newSignCmd()
	require.NoError(t, cmd.ParseFlags([]string{"--platform-url", signHumanPlatform, "--human-signer", "approver@example.com", "-f", policyPath}))
	err := selectHumanBrowserSigner(cmd, so)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--human-signer")
}
