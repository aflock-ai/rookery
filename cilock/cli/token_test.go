// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock token` is the one bearer verb: the enrolled agent's bearer when this
// machine has an agent for the platform, else the human session's token.

func runToken(t *testing.T, args ...string) (stdout string, err error) {
	t.Helper()
	var out bytes.Buffer
	cmd := TokenCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), err
}

func saveTestHumanSession(t *testing.T, platformURL string) {
	t.Helper()
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: platformURL, Token: "stored-human-session", Email: "person@example.com",
		AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour),
	}))
}

func TestTokenPrefersTheEnrolledAgent(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestHumanSession(t, platform.URL)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	out, err := runToken(t, "--platform-url", platform.URL)
	require.NoError(t, err)
	assert.Equal(t, "test-upload-bearer\n", out, "an enrolled agent outranks the human session, as it does for signing")
	assert.NotContains(t, out, agentTestSecret)
}

func TestTokenFallsBackToTheHumanSession(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestHumanSession(t, platform.URL)

	out, err := runToken(t, "--platform-url", platform.URL)
	require.NoError(t, err)
	assert.Equal(t, "stored-human-session\n", out)
}

// An agent that cannot be used is an error, never a silent switch to the
// person's session: the caller asked for this machine's identity and the
// machine signs as the agent.
func TestTokenUnusableAgentDoesNotFallBackToTheHuman(t *testing.T) {
	isolateAgentConfig(t)
	var calls atomic.Int32
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "should not be asked", http.StatusTeapot)
	}))
	t.Cleanup(platform.Close)
	saveTestHumanSession(t, platform.URL)
	saveTestAgent(t, platform.URL, time.Now().Add(-time.Minute))

	out, err := runToken(t, "--platform-url", platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "a-1")
	assert.Empty(t, out)
	assert.Zero(t, calls.Load(), "an expired agent is refused before the exchange")
}

func TestTokenSignedOutNamesBothWaysIn(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)

	out, err := runToken(t, "--platform-url", platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cilock login")
	assert.Contains(t, err.Error(), "cilock enroll agent")
	assert.Empty(t, out)
}

func TestTokenRefusesATerminal(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestHumanSession(t, platform.URL)
	was := agentBearerIsTerminal
	agentBearerIsTerminal = func(_ io.Writer) bool { return true }
	t.Cleanup(func() { agentBearerIsTerminal = was })

	out, err := runToken(t, "--platform-url", platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "terminal")
	assert.Empty(t, out)
}

// --agent-only is `cilock agent bearer`: the agent's bearer or an error, never the
// human session.
func TestTokenAgentFlagNeverReturnsTheHuman(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestHumanSession(t, platform.URL)

	out, err := runToken(t, "--agent-only", "--platform-url", platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no agent principal enrolled")
	assert.Empty(t, out)
}
