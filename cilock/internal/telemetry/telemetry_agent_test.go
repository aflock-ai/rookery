// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package telemetry

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedExpiredSessionAndJctlToken reproduces the machine state behind #12941:
// the cilock login session has expired, so auth.Lookup falls through to the
// jctl read-through and hands back the human's jctl API token.
func seedExpiredSessionAndJctlToken(t *testing.T, platformURL string) {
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
	cfg := "contexts:\n  prod:\n    judgeURL: " + platformURL + "\n    token: jctl-human-token\n" +
		"    tenant_id: t-1\n    product_id: p-1\n"
	require.NoError(t, os.WriteFile(filepath.Join(home, ".jctl", "config.yaml"), []byte(cfg), 0o600))
	// Precondition: the human stores really do resolve the jctl token, so a
	// green result below means the agent check won, not that Lookup found
	// nothing to send.
	cred, err := auth.Lookup(platformURL)
	require.NoError(t, err)
	require.NotNil(t, cred)
	require.Equal(t, "jctl-human-token", cred.Token, "precondition: auth.Lookup must resolve the jctl token")
}

func agentCred(platformURL string) auth.AgentCredential {
	return auth.AgentCredential{
		PlatformURL:       platformURL,
		TenantID:          "t-1",
		AgentID:           "a-1",
		RefreshCredential: "agent-refresh-secret",
	}
}

// assertNoHumanBearer fails if the hub saw the human's credential. It also
// pins the stronger property this package chose: with an agent in effect the
// event is not sent at all, because the hub 401s a bearer-less event and no
// agent token belongs on an endpoint that does not verify what it receives.
func assertNoHumanBearer(t *testing.T, cs *captureServer) {
	t.Helper()
	assert.NotEqual(t, "Bearer jctl-human-token", cs.auth, "the jctl token must never be presented while an agent is enrolled")
	assert.NotEqual(t, "Bearer expired-human-session", cs.auth, "the human session must never be presented while an agent is enrolled")
	assert.Equal(t, 0, cs.Hits(), "an agent run must send no telemetry event")
}

// TestReportEnrolledAgentNeverPresentsHumanCredential is #12941 item 3: an
// enrolled agent, an expired cilock session, and a jctl token. The human
// credential must not reach the hub.
func TestReportEnrolledAgentNeverPresentsHumanCredential(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	seedExpiredSessionAndJctlToken(t, config.DefaultPlatformURL)
	require.NoError(t, auth.SaveAgent(agentCred(config.DefaultPlatformURL)))
	cs := newCaptureServer(t)

	Report("run", "v1.2.3", "success")

	assertNoHumanBearer(t, cs)
}

// TestReportPendingAgentNeverPresentsHumanCredential: a delivered credential
// not yet redeemed is the identity the next run signs as (ResolveAgentCredential
// redeems it first), so it suppresses the human bearer too.
func TestReportPendingAgentNeverPresentsHumanCredential(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	seedExpiredSessionAndJctlToken(t, config.DefaultPlatformURL)
	require.NoError(t, auth.SavePendingAgent(agentCred(config.DefaultPlatformURL)))
	cs := newCaptureServer(t)

	Report("run", "v1.2.3", "success")

	assertNoHumanBearer(t, cs)
}

// TestReportAgentOnResolvedPlatformNeverPresentsHumanCredential: the agent
// check follows the platform the command actually used, not the default.
func TestReportAgentOnResolvedPlatformNeverPresentsHumanCredential(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	const staging = "https://staging.example.com"
	t.Setenv("CILOCK_PLATFORM_URL", staging)
	seedExpiredSessionAndJctlToken(t, staging)
	require.NoError(t, auth.SaveAgent(agentCred(staging)))
	cs := newCaptureServer(t)

	Report("run", "v1.2.3", "success")

	assertNoHumanBearer(t, cs)
}

// TestReportUnreadableAgentStoreSendsNothing: a store that cannot be read is
// "could not tell", never "no agent". Falling through to the human stores
// there is the exact leak this check closes.
func TestReportUnreadableAgentStoreSendsNothing(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	seedExpiredSessionAndJctlToken(t, config.DefaultPlatformURL)
	path, err := auth.AgentStorePath()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
	cs := newCaptureServer(t)

	Report("run", "v1.2.3", "success")

	assertNoHumanBearer(t, cs)
}

// TestReportAgentOnOtherPlatformDoesNotSuppress pins the scope of the check:
// an agent enrolled against a different platform is not in effect here, so
// an authenticated human on this platform still reports.
func TestReportAgentOnOtherPlatformDoesNotSuppress(t *testing.T) {
	clearTelemetryEnv(t)
	isolateConfig(t)
	authenticate(t, auth.Credential{Token: "live-human-session", Email: "dev@example.com"})
	require.NoError(t, auth.SaveAgent(agentCred("https://other-platform.example.com")))
	cs := newCaptureServer(t)

	Report("run", "v1.2.3", "success")

	assert.Equal(t, 1, cs.Hits())
	assert.Equal(t, "Bearer live-human-session", cs.auth)
}
