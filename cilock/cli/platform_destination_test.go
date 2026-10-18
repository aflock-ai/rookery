// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// "Connect to the platform" tells a self-hosted reader to keep
// --platform-url "$PLATFORM" on `cilock use` (#12072). The reason: with only a
// self-hosted session stored, a bare `use` targets the compiled default, not
// the platform they logged in to. It must not bind the self-hosted session; the
// flagged form must.
func TestUseTargetsTheCompiledDefaultUnlessToldOtherwise(t *testing.T) {
	isolateCLIConfig(t)
	const self = "https://platform.example.test"
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: self,
		Token:       "self-hosted-session",
		AuthMode:    auth.AuthModeBrowser,
		TenantID:    "t-1",
		ExpiresAt:   time.Now().Add(time.Hour),
	}))

	bare := UseCmd()
	bare.SetArgs([]string{"--product-id", "prod-9", "--product-name", "Widget"})
	bare.SetOut(&bytes.Buffer{})
	bare.SetErr(&bytes.Buffer{})
	err := bare.Execute()
	require.Error(t, err, "a bare use must not bind a session on the hosted default it was never logged in to")
	assert.Contains(t, err.Error(), "platform.testifysec.com", "the refusal names the hosted default it tried")
	got, lerr := auth.LookupAny(self)
	require.NoError(t, lerr)
	require.NotNil(t, got)
	assert.Empty(t, got.ProductID, "a bare use left the self-hosted session untouched")

	flagged := UseCmd()
	flagged.SetArgs([]string{"--platform-url", self, "--product-id", "prod-9", "--product-name", "Widget"})
	flagged.SetOut(&bytes.Buffer{})
	require.NoError(t, flagged.Execute())
	got, lerr = auth.LookupAny(self)
	require.NoError(t, lerr)
	assert.Equal(t, "prod-9", got.ProductID, "use --platform-url binds the self-hosted session")
}
