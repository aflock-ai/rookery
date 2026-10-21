// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
)

// Tier B over the device flow (judge docs/design/planned/device-key-enrollment-ceremony.md
// §4.1, §4.5), from the side of whoever answers cilock's requests: the key and
// its proof go out on cilock's own request, and nothing but a delivery of
// exactly that key, with no credential, is stored.

func newTestDeviceKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	thumb, err := agentdevicekey.Thumbprint(k.Public())
	require.NoError(t, err)
	return k, thumb
}

// deliverDeviceBound is the platform's answer for a device-bound principal:
// identifiers, the kind and the thumbprint, and no ciphertext.
func (f *fakeEnrollPlatform) deliverDeviceBound(thumbprint string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		d := agentEnrollDelivery{
			TokenType: agentEnrollTokenType, TenantID: devTestTenant, TenantName: "Acme",
			AgentID: "22222222-2222-2222-2222-222222222222", DisplayName: f.approval.Name,
			ExpiresAt: time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), Email: "human@example.com",
			CredentialKind: CredentialKindDeviceKey, DeviceKeyThumbprint: thumbprint,
		}
		if f.mutate != nil {
			f.mutate(&d)
		}
		_ = json.NewEncoder(w).Encode(d)
	}
}

// verifyProof checks the proof the way the platform does: an ES256 JWS of
// typ cilock-agent-enroll+jws, by the registered key, over the request with
// the proof removed.
func verifyProof(t *testing.T, pub *ecdsa.PublicKey, approval map[string]any) {
	t.Helper()
	dk := approval["device_key"].(map[string]any)
	parts := strings.Split(dk["proof"].(string), ".")
	require.Len(t, parts, 3)
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	assert.JSONEq(t, `{"alg":"ES256","typ":"cilock-agent-enroll+jws"}`, string(header))
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	delete(dk, "proof")
	want, err := json.Marshal(approval)
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(payload), "the proof covers exactly the request, proof removed")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.Len(t, sig, 64)
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	assert.True(t, ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])))
}

func TestDeviceEnrollRegistersTheKeyWithAProofAndStoresNoCredential(t *testing.T) {
	key, thumb := newTestDeviceKey(t)
	f := &fakeEnrollPlatform{}
	f.answers = []func(http.ResponseWriter){func(w http.ResponseWriter) { f.deliverDeviceBound(thumb)(w) }}
	res, _, err := runDeviceEnroll(t, f, EnrollParams{DeviceKey: &DeviceKey{Signer: key, Custody: "tpm"}})
	require.NoError(t, err)

	approval := f.codeReq["approval"].(map[string]any)
	dk, ok := approval["device_key"].(map[string]any)
	require.True(t, ok, "the key travels on cilock's own request")
	assert.ElementsMatch(t, []string{"jwk", "custody", "proof"}, keysOf(dk), "no thumbprint and no attested claim: the platform computes one and refuses the other")
	assert.Equal(t, "tpm", dk["custody"])
	jwk, err := agentdevicekey.PublicJWK(key.Public())
	require.NoError(t, err)
	gotJWK, _ := json.Marshal(dk["jwk"])
	assert.JSONEq(t, jwk, string(gotJWK))
	assert.Equal(t, float64(90*24*3600), approval["ttl_seconds"], "the device-bound default lifetime")
	verifyProof(t, &key.PublicKey, approval)

	pending, err := LookupPendingAgent(res.Cred.PlatformURL)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, CredentialKindDeviceKey, pending.CredentialKind)
	assert.Equal(t, thumb, pending.DeviceKeyThumbprint)
	assert.Empty(t, pending.RefreshCredential)
	active, err := LookupAgent(res.Cred.PlatformURL)
	require.NoError(t, err)
	assert.Nil(t, active, "pending until activated")
}

func TestDeviceEnrollRefusesADeliveryThatIsNotThisKey(t *testing.T) {
	key, thumb := newTestDeviceKey(t)
	_, otherThumb := newTestDeviceKey(t)
	for name, mutate := range map[string]func(*agentEnrollDelivery){
		"another key":                 func(d *agentEnrollDelivery) { d.DeviceKeyThumbprint = otherThumb },
		"no thumbprint":               func(d *agentEnrollDelivery) { d.DeviceKeyThumbprint = "" },
		"a bearer principal":          func(d *agentEnrollDelivery) { d.CredentialKind = "bearer" },
		"no kind at all":              func(d *agentEnrollDelivery) { d.CredentialKind = "" },
		"a sealed credential with it": func(d *agentEnrollDelivery) { d.SealedCredential, d.EphemeralPub = "c2VhbGVk", "ZXBo" },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeEnrollPlatform{mutate: mutate}
			f.answers = []func(http.ResponseWriter){func(w http.ResponseWriter) { f.deliverDeviceBound(thumb)(w) }}
			_, _, err := runDeviceEnroll(t, f, EnrollParams{DeviceKey: &DeviceKey{Signer: key, Custody: "tpm"}})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "nothing was stored")
			pending, lerr := LookupPendingAgent(f.url)
			require.NoError(t, lerr)
			assert.Nil(t, pending)
		})
	}
}

// A bearer ceremony never stores a device-bound delivery: the platform does
// not get to choose the tier after the fact.
func TestDeviceEnrollBearerRefusesADeviceBoundDelivery(t *testing.T) {
	_, thumb := newTestDeviceKey(t)
	f := &fakeEnrollPlatform{}
	f.answers = []func(http.ResponseWriter){func(w http.ResponseWriter) { f.deliverDeviceBound(thumb)(w) }}
	_, _, err := runDeviceEnroll(t, f, EnrollParams{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was stored")
	_, hasKey := f.codeReq["approval"].(map[string]any)["device_key"]
	assert.False(t, hasKey)
}

func TestDeviceKeyNeverTravelsThroughTheBrowser(t *testing.T) {
	isolateConfig(t)
	key, _ := newTestDeviceKey(t)
	_, err := BrowserEnroll("https://platform.example", EnrollParams{DeviceKey: &DeviceKey{Signer: key, Custody: "tpm"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device flow only")
}

func TestDeviceEnrollRefusesACustodyOutsideTheEnum(t *testing.T) {
	key, _ := newTestDeviceKey(t)
	f := &fakeEnrollPlatform{}
	_, _, err := runDeviceEnroll(t, f, EnrollParams{DeviceKey: &DeviceKey{Signer: key, Custody: "yubikey"}})
	require.Error(t, err)
	assert.Nil(t, f.codeReq, "refused before the platform is asked")
}

// The bearer exchange never runs for a device-bound principal: it has no
// refresh credential to present, and an empty bearer is not a credential.
// Without a device key to sign with, it refuses before any round trip.
func TestDeviceBoundExchangeWithoutAKeyRefusesWithoutARoundTrip(t *testing.T) {
	isolateConfig(t)
	prev := AgentDeviceKeyOpener
	AgentDeviceKeyOpener = nil
	t.Cleanup(func() { AgentDeviceKeyOpener = prev })
	_, err := ExchangeAgentCredential("https://platform.example", AgentCredential{
		PlatformURL: "https://platform.example", TenantID: devTestTenant, AgentID: "a",
		CredentialKind: CredentialKindDeviceKey, DeviceKeyThumbprint: "t",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), ErrNoAgentDeviceKey.Error())
	assert.False(t, IsAgentCredentialRejected(err), "not a platform refusal: the entry is kept")
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
