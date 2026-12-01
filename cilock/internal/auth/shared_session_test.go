// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"os"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/platformauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

// TestRetiredSharedSessionFlagChangesNothing pins decision 29 (2026-12-01):
// the shared-session path is deleted, so JUDGE_SHARED_SESSION, at the values
// that once turned it on, leaves cilock on its own credential file. Save
// writes that file, Lookup, Resolve, SetScope, SetTrustBundleSPKI,
// ActivePlatformURL and Delete work on it, the session stays pinnable, and
// nothing is written to the keyring store the flag used to select.
func TestRetiredSharedSessionFlagChangesNothing(t *testing.T) {
	const platform = "https://p.example.com"
	for _, flag := range []string{"unset", "", "1", "true"} {
		t.Run("JUDGE_SHARED_SESSION="+flag, func(t *testing.T) {
			isolateHome(t, t.TempDir())
			t.Setenv("JUDGE_DISABLE_KEYRING", "")
			keyring.MockInit()
			t.Setenv(RetiredSharedSessionEnv, flag)
			if flag == "unset" {
				require.NoError(t, os.Unsetenv(RetiredSharedSessionEnv))
			}

			require.NoError(t, Save(Credential{PlatformURL: platform, Token: "file-token", AuthMode: AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour)}))
			path, err := StorePath()
			require.NoError(t, err)
			raw, err := os.ReadFile(path) //nolint:gosec // the test's own store under a temp HOME
			require.NoError(t, err)
			assert.Contains(t, string(raw), "file-token", "Save writes cilock's credential file")

			got, err := Lookup(platform)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "file-token", got.Token)
			assert.Equal(t, platform, ActivePlatformURL())

			require.NoError(t, SetScope(platform, "tenant-1", "Tenant", "product-1", "Product"))
			persisted, err := SetTrustBundleSPKI(platform, "pinned-spki")
			require.NoError(t, err)
			require.True(t, persisted)
			resolved, err := Resolve(platform, ForBearer)
			require.NoError(t, err)
			require.NotNil(t, resolved)
			assert.NotEqual(t, sourceJctl, resolved.Source, "resolved from cilock's own store, not the jctl read-through")
			assert.True(t, resolved.Has(CapCanPinTrust))
			assert.Equal(t, "tenant-1", resolved.TenantID)
			assert.Equal(t, "pinned-spki", resolved.TrustBundleSPKI)

			// The keyring-backed store the flag once selected holds nothing.
			shared, err := platformauth.DefaultStore()
			require.NoError(t, err)
			assert.Empty(t, shared.ActivePlatformURL(), "nothing was written to the shared keyring store")
			inShared, _, err := shared.Snapshot()
			require.NoError(t, err)
			assert.Empty(t, inShared)

			removed, err := Delete(platform)
			require.NoError(t, err)
			require.True(t, removed)
			raw, err = os.ReadFile(path) //nolint:gosec // as above
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "file-token", "Delete removes it from the credential file")
		})
	}
}
