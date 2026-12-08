// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

func stubEnrollSession(t *testing.T, sess *auth.Credential, err error) {
	t.Helper()
	prev := lookupEnrollSession
	lookupEnrollSession = func(string) (*auth.Credential, error) { return sess, err }
	t.Cleanup(func() { lookupEnrollSession = prev })
}

func TestBindEnrollApprover(t *testing.T) {
	session := &auth.Credential{PlatformURL: enrollPlatform, TenantID: victimTenant, Email: "human@example.com"}

	t.Run("the session's person, on the device flow", func(t *testing.T) {
		stubEnrollSession(t, session, nil)
		var out bytes.Buffer
		got, err := bindEnrollApprover(&out, enrollPlatform, "", false, true)
		require.NoError(t, err)
		assert.Equal(t, "human@example.com", got)
		assert.Contains(t, out.String(), "Bound to approver human@example.com")
	})
	t.Run("the browser flow reports, never binds", func(t *testing.T) {
		stubEnrollSession(t, session, nil)
		var out bytes.Buffer
		got, err := bindEnrollApprover(&out, enrollPlatform, "", false, false)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Contains(t, out.String(), "does not bind who approves")
	})
	t.Run("--approver beats the session", func(t *testing.T) {
		stubEnrollSession(t, session, nil)
		got, err := bindEnrollApprover(io.Discard, enrollPlatform, " admin@example.com ", true, true)
		require.NoError(t, err)
		assert.Equal(t, "admin@example.com", got)
	})
	t.Run("--approver on the browser flow refuses", func(t *testing.T) {
		stubEnrollSession(t, nil, nil)
		_, err := bindEnrollApprover(io.Discard, enrollPlatform, "admin@example.com", true, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "device flow only")
	})
	t.Run("--approver that is not an address refuses", func(t *testing.T) {
		stubEnrollSession(t, nil, nil)
		for _, bad := range []string{"", "  ", "admin", "@example.com", "admin@", "a@b@example.com", "a@exa mple.com", "<admin@example.com>", "admin@example.com,", "a@example.com;b@example.com"} {
			_, err := bindEnrollApprover(io.Discard, enrollPlatform, bad, true, true)
			assert.Error(t, err, bad)
		}
	})
	t.Run("no session, or one with no email, is unbound", func(t *testing.T) {
		stubEnrollSession(t, nil, nil)
		var none bytes.Buffer
		got, err := bindEnrollApprover(&none, enrollPlatform, "", false, true)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Contains(t, none.String(), "Pass --approver <email> to bind it", "no session is said too")
		stubEnrollSession(t, &auth.Credential{PlatformURL: enrollPlatform, TenantID: victimTenant}, nil)
		var out bytes.Buffer
		got, err = bindEnrollApprover(&out, enrollPlatform, "", false, true)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Contains(t, out.String(), "names an email: anyone", "an unbound approver is said, never silent")
	})
	t.Run("a session that cannot be read refuses", func(t *testing.T) {
		stubEnrollSession(t, nil, errors.New("store unreadable"))
		_, err := bindEnrollApprover(io.Discard, enrollPlatform, "", false, true)
		require.Error(t, err)
		// The browser flow binds no approver, so it never reads the store.
		got, err := bindEnrollApprover(io.Discard, enrollPlatform, "", false, false)
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// --approver chooses the device flow unless --device=false was given, which
// bindEnrollApprover then refuses.
func TestApproverChoosesTheDeviceFlow(t *testing.T) {
	desktop := func(string) string { return "" }
	assert.True(t, enrollUsesDeviceFlow(desktop, "darwin", false, false, false, true))
	assert.False(t, enrollUsesDeviceFlow(desktop, "darwin", false, true, false, true), "an explicit --device=false is kept, and refused later")
	assert.False(t, enrollUsesDeviceFlow(desktop, "darwin", false, false, false, false))
	assert.True(t, enrollUsesDeviceFlow(desktop, "darwin", true, false, false, false), "a workload is always the device flow")
}

// An explicitly empty --approver (an unset variable in a script) refuses
// before any code is issued; it never runs the ceremony unbound.
func TestEnrollAgentRefusesAnEmptyApprover(t *testing.T) {
	stubEnrollSession(t, nil, nil)
	cmd := EnrollAgentCmd()
	cmd.SetArgs([]string{"--platform-url", enrollPlatform, "--tenant", victimTenant, "--approver", ""})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not one email address")
}
