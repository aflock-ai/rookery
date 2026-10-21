// Copyright 2025 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package secretscan provides functionality for detecting secrets and sensitive information.
// This file (digest_test.go) tests the keyed finding fingerprint (#14387).
package secretscan

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Within one attestor (one run) the same secret gets the same fingerprint and
// different secrets get different ones: that is what dedupe needs.
func TestFingerprintStableWithinARun(t *testing.T) {
	a := New()
	assert.Equal(t, a.fingerprint("test-secret-value"), a.fingerprint("test-secret-value"))
	assert.NotEqual(t, a.fingerprint("secret-one"), a.fingerprint("secret-two"))
	assertFingerprintShape(t, a.fingerprint("test-secret-value"))
}

// Two runs never agree on a fingerprint, so one cannot be recomputed later.
func TestFingerprintDiffersAcrossRuns(t *testing.T) {
	assert.NotEqual(t, New().fingerprint("test-secret-value"), New().fingerprint("test-secret-value"))
}

// The fingerprint is not a plain digest of the secret.
func TestFingerprintIsNotAPlainDigest(t *testing.T) {
	sum := sha256.Sum256([]byte("test-secret-value"))
	assert.NotContains(t, New().fingerprint("test-secret-value"), hex.EncodeToString(sum[:]))
}

// A cleared key is never used empty: an HMAC under an empty key is as
// confirmable as a plain hash.
func TestFingerprintNeverUsesAnEmptyKey(t *testing.T) {
	a := New()
	a.clearFingerprintKey()
	fp := a.fingerprint("test-secret-value")
	require.Len(t, a.fingerprintKey, 32, "a fresh key was not drawn")

	mac := hmac.New(sha256.New, nil)
	mac.Write([]byte(fingerprintLabel + "test-secret-value"))
	assert.NotEqual(t, "hmac-sha256:"+hex.EncodeToString(mac.Sum(nil)), fp, "the fingerprint used an empty key")
}

// Attest draws its own key and drops it when it returns; the key never
// reaches the predicate.
func TestAttestDropsTheKey(t *testing.T) {
	a := New()
	ctx, err := attestation.NewContext("fp", []attestation.Attestor{a}, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	assert.Empty(t, a.fingerprintKey, "the key outlived the run")

	b, err := json.Marshal(a)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"fingerprints":{"scope":"run"}`)
	assert.False(t, strings.Contains(string(b), "fingerprintKey"))
}
