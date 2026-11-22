// jade:ring local
package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A device-bound principal in the store: no refresh credential, its key's
// thumbprint instead, and a store version that tells every reader written
// before it to stop rather than misread it.

func deviceBound(id string) AgentCredential {
	return AgentCredential{PlatformURL: "https://p.example.com", TenantID: "t-1", AgentID: id,
		CredentialKind: CredentialKindDeviceKey, DeviceKeyThumbprint: "thumb-" + id, ExpiresAt: time.Now().Add(90 * 24 * time.Hour).UTC()}
}

func storeVersion(t *testing.T) int {
	t.Helper()
	path, err := AgentStorePath()
	require.NoError(t, err)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var v struct{ Version int }
	require.NoError(t, json.Unmarshal(raw, &v))
	return v.Version
}

func TestStoreHoldsADeviceBoundPrincipalAtItsOwnVersion(t *testing.T) {
	for name, arrange := range map[string]func(t *testing.T){
		"a new store":       isolateConfig,
		"a version 2 store": useV2Store,
	} {
		t.Run(name, func(t *testing.T) {
			arrange(t)
			require.NoError(t, AgentStoreAdmitsDeviceBound())
			c := deviceBound("tier-b")
			require.NoError(t, SavePendingAgent(c))
			assert.Equal(t, storeFormatDeviceKey, storeVersion(t))
			got, err := LookupPendingAgent(c.PlatformURL)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.True(t, got.IsDeviceBound())
			assert.Equal(t, "thumb-tier-b", got.DeviceKeyThumbprint)
			assert.Empty(t, got.RefreshCredential)

			// A bearer identity beside it still saves and reads, at the same version.
			require.NoError(t, SaveAgent(v2Credential("bearer")))
			assert.Equal(t, storeFormatDeviceKey, storeVersion(t))
			require.NoError(t, PromotePendingAgentIf(c))
			list, err := ListAgents(c.PlatformURL, false)
			require.NoError(t, err)
			assert.Len(t, list, 2)
		})
	}
}

// A version 1 store that holds identities is never rewritten to admit one:
// its readers (git's signer among them) would all be cut off.
func TestStoreRefusesADeviceBoundPrincipalInAPopulatedVersion1Store(t *testing.T) {
	isolateConfig(t)
	path, before := writeV1Store(t, []AgentCredential{v2Credential("old")}, nil)
	require.ErrorIs(t, AgentStoreAdmitsDeviceBound(), ErrAgentStoreNeedsMigration)
	require.ErrorIs(t, SavePendingAgent(deviceBound("tier-b")), ErrAgentStoreNeedsMigration)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the store is unchanged")
}

func TestStoreRefusesAMixedUpCredentialShape(t *testing.T) {
	useV2Store(t)
	withSecret := deviceBound("a")
	withSecret.RefreshCredential = "secret"
	noThumb := deviceBound("b")
	noThumb.DeviceKeyThumbprint = ""
	bearerWithThumb := v2Credential("c")
	bearerWithThumb.DeviceKeyThumbprint = "thumb"
	unknownKind := v2Credential("d")
	unknownKind.CredentialKind = "yubikey"
	for name, c := range map[string]AgentCredential{
		"device-bound with a refresh credential": withSecret,
		"device-bound with no thumbprint":        noThumb,
		"bearer with a thumbprint":               bearerWithThumb,
		"an unknown kind":                        unknownKind,
	} {
		assert.Error(t, SavePendingAgent(c), name)
	}
	s, err := loadAgents()
	require.NoError(t, err)
	assert.Empty(t, s.Pending)
}

// A hand-edited store cannot slip a device-bound entry past a version that
// does not announce it, and a version past this binary's is refused.
func TestStoreReadRefusesADeviceBoundEntryUnderAnotherVersion(t *testing.T) {
	for _, version := range []int{2, 5} {
		isolateConfig(t)
		path, err := AgentStorePath()
		require.NoError(t, err)
		data, err := json.Marshal(map[string]any{"version": version, "agents": []AgentCredential{deviceBound("x")}})
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, data, 0o600))
		_, err = LookupAgent("https://p.example.com")
		require.Error(t, err, "version %d", version)
		assert.False(t, errors.Is(err, os.ErrNotExist))
	}
}
