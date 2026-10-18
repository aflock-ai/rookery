// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"encoding/json"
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

// `cilock agent bearer` hands a calling program (jade) the enrolled agent's
// short-lived platform bearer over a pipe, so the program never reads the
// refresh credential or reimplements the exchange.

func runAgentBearer(t *testing.T, platformURL string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"bearer", "--platform-url", platformURL})
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func saveTestAgent(t *testing.T, platformURL string, expires time.Time) {
	t.Helper()
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL:       platformURL,
		TenantID:          "t-1",
		AgentID:           "a-1",
		RefreshCredential: agentTestSecret,
		ExpiresAt:         expires,
	}))
}

func TestAgentBearerWritesOnlyTheBearer(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	stdout, stderr, err := runAgentBearer(t, platform.URL)
	require.NoError(t, err)
	assert.Equal(t, "test-upload-bearer\n", stdout, "stdout carries the bearer and nothing else")
	assert.NotContains(t, stdout+stderr, agentTestSecret, "the refresh credential never leaves the store")
}

func TestAgentBearerWithNoAgentIsAnErrorNamingThePlatform(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	stdout, _, err := runAgentBearer(t, platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no agent principal enrolled")
	assert.Contains(t, err.Error(), platform.URL)
	assert.Empty(t, stdout)
}

func TestAgentBearerExpiredAgentIsRefusedLocallyByName(t *testing.T) {
	isolateAgentConfig(t)
	var calls atomic.Int32
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "should not be asked", http.StatusTeapot)
	}))
	t.Cleanup(platform.Close)
	saveTestAgent(t, platform.URL, time.Now().Add(-time.Minute))

	stdout, _, err := runAgentBearer(t, platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "a-1", "the error names the agent")
	assert.Contains(t, err.Error(), "t-1", "and its tenant")
	assert.NotContains(t, err.Error(), agentTestSecret)
	assert.Empty(t, stdout)
	assert.Zero(t, calls.Load(), "an expired credential is never presented")
}

func TestAgentBearerRefusalAndMissingBearerNameTheAgent(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"refused": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"credential not accepted"}`, http.StatusUnauthorized)
		},
		"no upload bearer": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token": agentTestJWT(agentTestSPIFFEID), "token_type": "oidc", "spiffe_id": agentTestSPIFFEID,
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolateAgentConfig(t)
			platform := httptest.NewServer(answer)
			t.Cleanup(platform.Close)
			saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

			stdout, _, err := runAgentBearer(t, platform.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "a-1")
			assert.NotContains(t, err.Error(), agentTestSecret)
			assert.Empty(t, stdout)
		})
	}
}

func TestAgentBearerRefusesATerminal(t *testing.T) {
	isolateAgentConfig(t)
	var calls atomic.Int32
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(platform.Close)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	prev := agentBearerIsTerminal
	agentBearerIsTerminal = func(io.Writer) bool { return true }
	t.Cleanup(func() { agentBearerIsTerminal = prev })

	stdout, _, err := runAgentBearer(t, platform.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "terminal")
	assert.Empty(t, stdout)
	assert.Zero(t, calls.Load(), "nothing is exchanged for a bearer that would land on a screen")
}
