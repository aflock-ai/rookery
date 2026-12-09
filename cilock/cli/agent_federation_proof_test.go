// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The argv jade runs (jade/cmd/agent_aws.go federationProofArgv) parses and
// reaches the command: a bearer agent is refused by the command itself, not
// by flag parsing, and nothing reaches stdout.
func TestAgentFederationProofAcceptsJadeArgv(t *testing.T) {
	isolateAgentConfig(t)
	platform := agentExchangePlatform(t)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	var out, errOut bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"federation-proof", "--audience", "sts.amazonaws.com", "--platform-url", platform.URL})
	err := cmd.Execute()
	require.ErrorContains(t, err, "bearer credential")
	assert.Empty(t, out.String())
	assert.NotContains(t, errOut.String(), "Usage:")
}

func TestAgentFederationProofRequiresAudience(t *testing.T) {
	isolateAgentConfig(t)
	var out bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"federation-proof", "--platform-url", "https://p.example"})
	require.ErrorContains(t, cmd.Execute(), `"audience" not set`)
}

// A device-bound agent gets exactly one JSON line on stdout with the four
// fields jade's parseFederationProof requires, and nothing else.
func TestAgentFederationProofWritesOneJSONLine(t *testing.T) {
	isolateAgentConfig(t)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	thumb, err := agentdevicekey.Thumbprint(k.Public())
	require.NoError(t, err)
	prev := auth.AgentDeviceKeyOpener
	auth.AgentDeviceKeyOpener = func(auth.AgentCredential) (crypto.Signer, func(), error) { return k, nil, nil }
	t.Cleanup(func() { auth.AgentDeviceKeyOpener = prev })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No require here: FailNow must run on the test goroutine. A wrong
		// path gets a 404 and cmd.Execute reports it below.
		if r.URL.Path != "/api/agent/exchange-nonce" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"nonce":"bm9uY2U"}`))
	}))
	t.Cleanup(srv.Close)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL: srv.URL, TenantID: "t-1", AgentID: "a-1", ExpiresAt: time.Now().Add(time.Hour),
		CredentialKind: auth.CredentialKindDeviceKey, DeviceKeyThumbprint: thumb,
	}))

	var out, errOut bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"federation-proof", "--audience", "sts.amazonaws.com", "--platform-url", srv.URL})
	require.NoError(t, cmd.Execute(), errOut.String())
	line, rest, _ := strings.Cut(out.String(), "\n")
	assert.Empty(t, rest, "exactly one line")
	var got map[string]string
	require.NoError(t, json.Unmarshal([]byte(line), &got))
	assert.Equal(t, "t-1", got["tenant_id"])
	assert.Equal(t, "a-1", got["agent_id"])
	assert.Equal(t, "bm9uY2U", got["nonce"])
	assert.Len(t, strings.Split(got["proof"], "."), 3)
	assert.Len(t, got, 4)
}

// With no agent enrolled the error names one command a shell runs as is: a
// `tpm|secure_enclave` choice inside it would be a pipeline, and
// --platform-url would never reach cilock.
func TestAgentFederationProofNoAgentHintIsOneCommand(t *testing.T) {
	isolateAgentConfig(t)
	var out bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"federation-proof", "--audience", "sts.amazonaws.com", "--platform-url", "https://p.example"})
	err := cmd.Execute()
	require.Error(t, err)
	parts := strings.Split(err.Error(), "`")
	require.Len(t, parts, 3, "one backquoted command in %q", err)
	assert.Equal(t, "cilock enroll agent --tenant <tenant-uuid> --device --device-key tpm --platform-url https://p.example", parts[1])
	assert.Contains(t, parts[2], "secure_enclave")
}
