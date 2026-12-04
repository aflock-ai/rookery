// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// applianceAPIToken is the claim shape judge-api's createCredential signs for
// an OAUTH credential (#24906): iss "judge-api", aud ["judge-api",
// "{platform}/login"]. The signature is never checked client-side.
func applianceAPIToken(t *testing.T, platform string, exp time.Time) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"iss": "judge-api",
		"sub": "8a1f3c2e-0000-4000-8000-000000000001",
		"aud": []string{"judge-api", platform + "/login"},
		"exp": exp.Unix(),
	})
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"ES384","typ":"JWT"}`)) + "." + enc(body) + ".sig"
}

func runTokenLogin(t *testing.T, platform, token string) error {
	t.Helper()
	cmd := LoginCmd()
	cmd.SetArgs([]string{"--platform-url", platform, "--token", "-",
		"--tenant-id", "t-1", "--product-id", "p-1"})
	cmd.SetIn(strings.NewReader(token + "\n"))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	return cmd.Execute()
}

// TestLoginCmd_ApplianceToken is #24906 end to end through `cilock login
// --token -`, the documented headless path.
func TestLoginCmd_ApplianceToken(t *testing.T) {
	const appliance = "https://appliance.qa-uscourts.internal"

	t.Run("this appliance's api credential logs in", func(t *testing.T) {
		isolateCLIConfig(t)
		tok := applianceAPIToken(t, appliance, time.Now().Add(time.Hour))
		require.NoError(t, runTokenLogin(t, appliance, tok))
		got, err := auth.LookupAny(appliance)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, tok, got.Token)
	})

	t.Run("another platform's api credential is refused", func(t *testing.T) {
		isolateCLIConfig(t)
		tok := applianceAPIToken(t, "https://platform.testifysec.com", time.Now().Add(time.Hour))
		require.Error(t, runTokenLogin(t, appliance, tok))
		got, _ := auth.LookupAny(appliance)
		assert.Nil(t, got, "a refused token must not be stored")
	})

	t.Run("an expired api credential is refused", func(t *testing.T) {
		isolateCLIConfig(t)
		tok := applianceAPIToken(t, appliance, time.Now().Add(-time.Minute))
		err := runTokenLogin(t, appliance, tok)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "expired")
		got, _ := auth.LookupAnyIncludingExpired(appliance)
		assert.Nil(t, got, "an expired token must not be stored")
	})

	t.Run("cleartext http to a non-loopback appliance is refused", func(t *testing.T) {
		isolateCLIConfig(t)
		const plain = "http://appliance.qa-uscourts.internal"
		err := runTokenLogin(t, plain, applianceAPIToken(t, plain, time.Now().Add(time.Hour)))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https")
		got, _ := auth.LookupAnyIncludingExpired(plain)
		assert.Nil(t, got, "no bearer is stored for a cleartext platform")
	})
}
