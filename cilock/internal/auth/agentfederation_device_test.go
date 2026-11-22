// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The same vector as judge-api's TestAgentFederationDigestGoldenVector; a
// change on one side without the other breaks every device-bound federation.
func TestAgentFederationDigestGoldenVector(t *testing.T) {
	tn, ag := "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	assert.Equal(t, "sha256:1720741edca21b2e775066816ce71ecea31114f09c4dd8d2ac11a26cf453e7d4",
		AgentFederationDigest(tn, ag, "sts.amazonaws.com"))
	assert.Equal(t, "sha256:3f7e3712e99b4e60f22ebcbf9fea53c78fe30821af1b648856324bab9bc319e7",
		AgentFederationDigest(tn, ag, "https://api.anthropic.com"))
}

func TestFederationProofNamesTheFederationDoorAndDigest(t *testing.T) {
	isolateConfig(t)
	key, thumb := newTestDeviceKey(t)
	closes := useDeviceKey(t, key, nil)
	f := newFakeDevicePlatform(t, &key.PublicKey)
	cred := deviceCred(f.srv.URL, thumb)

	got, err := SignAgentFederationProof(f.srv.URL, cred, "urn:testifysec:aud:octo-sts")
	require.NoError(t, err)
	assert.Equal(t, cred.TenantID, got.TenantID)
	assert.Equal(t, cred.AgentID, got.AgentID)
	assert.Contains(t, f.nonces, got.Nonce, "the nonce is one the platform issued")
	assert.Equal(t, 1, *closes, "the key is released")
	assert.Zero(t, f.exchanges, "cilock never calls a door with the proof")

	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(got.Proof, ".")[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	assert.Equal(t, f.srv.URL+"/api/agent/federation-token", claims["htu"])
	assert.Equal(t, "POST", claims["htm"])
	assert.Equal(t, got.Nonce, claims["nonce"])
	assert.Equal(t, cred.AgentID, claims["agent_id"])
	assert.Equal(t, AgentFederationDigest(cred.TenantID, cred.AgentID, "urn:testifysec:aud:octo-sts"), claims["digest"])
}

func TestFederationProofRefusesBeforeSpendingANonce(t *testing.T) {
	isolateConfig(t)
	key, thumb := newTestDeviceKey(t)
	useDeviceKey(t, key, nil)
	f := newFakeDevicePlatform(t, &key.PublicKey)

	bearer := deviceCred(f.srv.URL, "")
	bearer.CredentialKind = ""
	_, err := SignAgentFederationProof(f.srv.URL, bearer, "sts.amazonaws.com")
	require.ErrorContains(t, err, "bearer credential")

	for _, aud := range []string{"", "a\n00000000-0000-4000-8000-000000000009"} {
		_, err = SignAgentFederationProof(f.srv.URL, deviceCred(f.srv.URL, thumb), aud)
		require.ErrorContains(t, err, "one non-empty line")
	}
	assert.Zero(t, f.nonceFetches)
}
