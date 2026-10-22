// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// App Attest evidence on a secure_enclave device key (judge
// docs/design/planned/macos-app-attest.md). cilock carries it; the platform
// verifies it. What cilock must get right is the challenge it hands the
// helper and where the evidence sits in the request.

type fakeAppAttester struct {
	challenge []byte
	err       error
}

func (f *fakeAppAttester) AppAttest(challenge []byte) ([]byte, []byte, error) {
	f.challenge = challenge
	if f.err != nil {
		return nil, nil, f.err
	}
	return []byte("key-id"), []byte("attestation"), nil
}

// The platform's vector (judge-api TestAppAttestChallengeVector): the two
// sides hash the same fixed spellings, never a JSON form.
func TestAppAttestChallengeMatchesThePlatform(t *testing.T) {
	require.Equal(t, "f4f0acc8b6d2755c0c2e758baec881b1b2a6d8956ae1f38783876359af7d735f",
		hex.EncodeToString(appAttestChallenge("seal", "state")))
}

func TestDeviceEnrollCarriesAppAttestOutsideTheProof(t *testing.T) {
	k, _ := newTestDeviceKey(t)
	att := &fakeAppAttester{}
	base := agentEnrollApproval{Kind: agentEnrollKind, SealPub: "seal", State: "state", Name: "mac", TTLSeconds: 3600, Host: "mac"}
	raw, _, err := signedDeviceEnrollApproval(base, &DeviceKey{Signer: k, Custody: "secure_enclave", AppAttest: att})
	require.NoError(t, err)
	require.Equal(t, appAttestChallenge("seal", "state"), att.challenge, "the helper is asked about THIS request")

	var approval map[string]any
	require.NoError(t, json.Unmarshal(raw, &approval))
	dk := approval["device_key"].(map[string]any)
	require.Equal(t, map[string]any{"key_id": "a2V5LWlk", "attestation": "YXR0ZXN0YXRpb24="}, dk["app_attest"], "standard base64, as the platform decodes")

	// The proof's payload is the request with the proof AND the attestation
	// removed; verifyProof removes the proof itself.
	delete(dk, "app_attest")
	verifyProof(t, &k.PublicKey, approval)
}

func TestDeviceEnrollAppAttestRefusals(t *testing.T) {
	k, _ := newTestDeviceKey(t)
	base := agentEnrollApproval{Kind: agentEnrollKind, SealPub: "seal", State: "state", Name: "mac", TTLSeconds: 3600, Host: "mac"}

	t.Run("a tpm key", func(t *testing.T) {
		_, _, err := signedDeviceEnrollApproval(base, &DeviceKey{Signer: k, Custody: "tpm", AppAttest: &fakeAppAttester{}})
		require.ErrorContains(t, err, "secure_enclave key only")
	})
	t.Run("a transient helper failure refuses rather than enrolling claimed", func(t *testing.T) {
		var warned []string
		raw, _, err := signedDeviceEnrollApproval(base, &DeviceKey{Signer: k, Custody: "secure_enclave",
			AppAttest: &fakeAppAttester{err: errors.New("network unreachable")}, Warn: func(m string) { warned = append(warned, m) }})
		require.ErrorContains(t, err, "app attest: network unreachable")
		require.Nil(t, raw)
		require.Empty(t, warned)
	})
}

// A Mac without App Attest (before macOS 27, or a helper without the
// entitlement) still enrolls: claimed custody, and the person is told why
// and what to do about it.
func TestDeviceEnrollWithoutAppAttestEnrollsClaimedAndWarns(t *testing.T) {
	k, _ := newTestDeviceKey(t)
	base := agentEnrollApproval{Kind: agentEnrollKind, SealPub: "seal", State: "state", Name: "mac", TTLSeconds: 3600, Host: "mac"}
	for name, attester := range map[string]AppAttester{
		"the attester says unsupported": &fakeAppAttester{err: fmt.Errorf("helper answered no_app_attest: %w", ErrAppAttestUnsupported)},
		"no attester at all":            nil,
	} {
		t.Run(name, func(t *testing.T) {
			var warned []string
			raw, _, err := signedDeviceEnrollApproval(base, &DeviceKey{Signer: k, Custody: "secure_enclave",
				AppAttest: attester, Warn: func(m string) { warned = append(warned, m) }})
			require.NoError(t, err)
			require.Equal(t, []string{AppAttestUnsupportedWarning}, warned)
			require.Contains(t, warned[0], "macOS 27")
			require.Contains(t, warned[0], "claimed, not attested")

			var approval map[string]any
			require.NoError(t, json.Unmarshal(raw, &approval))
			dk := approval["device_key"].(map[string]any)
			require.NotContains(t, dk, "app_attest")
			verifyProof(t, &k.PublicKey, approval)
		})
	}
	t.Run("a tpm key is not warned about", func(t *testing.T) {
		var warned []string
		_, _, err := signedDeviceEnrollApproval(base, &DeviceKey{Signer: k, Custody: "tpm", Warn: func(m string) { warned = append(warned, m) }})
		require.NoError(t, err)
		require.Empty(t, warned)
	})
}
