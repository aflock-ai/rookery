// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSave_ReloginKeepsTrustPin (#12614): a login builds a fresh credential
// that knows nothing of the GHSA #5988 trust pin. Save must carry the stored
// pin forward for the same platform, in both backends, or every re-login
// resets verify to trust-on-first-use. Logout (Delete) stays the reset.
func TestSave_ReloginKeepsTrustPin(t *testing.T) {
	for name, setup := range map[string]func(*testing.T){
		"legacy-file": func(t *testing.T) {
			isolateHome(t, t.TempDir())
			t.Setenv(sharedSessionEnvVar, "")
		},
		"shared-store": enableSharedSession,
	} {
		t.Run(name, func(t *testing.T) {
			setup(t)
			const platform = "https://p.example.com"
			login := func(token string) {
				t.Helper()
				require.NoError(t, Save(Credential{
					PlatformURL: platform + "/", // same platform, unnormalized spelling
					Token:       token,
					AuthMode:    AuthModeBrowser,
					ExpiresAt:   time.Now().Add(time.Hour),
				}))
			}

			login("first")
			require.Equal(t, name == "shared-store", useShared(), "the subtest must exercise the backend it names")
			persisted, err := SetTrustBundleSPKI(platform, "pinned-spki")
			require.NoError(t, err)
			require.True(t, persisted)

			login("second")
			got, err := Resolve(platform, ForBearer)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, "second", got.Token, "the login's new token is stored")
			assert.Equal(t, "pinned-spki", got.TrustBundleSPKI, "re-login dropped the trust pin (#12614)")

			removed, err := Delete(platform)
			require.NoError(t, err)
			require.True(t, removed)
			login("third")
			got, err = Resolve(platform, ForBearer)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Empty(t, got.TrustBundleSPKI, "logout is the explicit reset; a login after it starts unpinned")
		})
	}
}
