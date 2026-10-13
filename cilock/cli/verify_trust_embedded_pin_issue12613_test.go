// jade:ring local

// Copyright 2026 The Aflock Authors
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

package cli

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pemOf(certs ...*x509.Certificate) []byte {
	out := make([]byte, 0, 1024*len(certs))
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: c.Raw})...)
	}
	return out
}

// #12613: a release build's embedded roots pin the policy signer. The attacker
// controls what discovery serves (one first-use window, or a re-login that
// reset the pin) and adds their own root B. B must never join the pool the
// embedded signer identity is checked under, or B mints a leaf for the release
// signer's email and a forged policy verifies.
func TestSignatureTrust_DiscoveryCannotWidenEmbeddedRoots(t *testing.T) {
	emb, embFulcio, embTSA := trustTestEmbedded(t, releaseSigner())
	attackerRoot, attackerKey, _ := trustTestCert(t, "attacker root", nil, nil)
	attackerInter, _, _ := trustTestCert(t, "attacker intermediate", attackerRoot, attackerKey)
	attackerTSA, _, _ := trustTestCert(t, "attacker tsa", nil, nil)

	for name, vo := range map[string]options.VerifyOptions{
		"extra root":              {PolicyCARootsPEM: pemOf(embFulcio, attackerRoot)},
		"extra intermediate":      {PolicyCARootsPEM: pemOf(attackerInter, embFulcio)},
		"replaced root":           {PolicyCARootsPEM: pemOf(attackerRoot)},
		"extra tsa":               {PolicyTSAChainPEM: pemOf(embTSA, attackerTSA)},
		"replaced tsa":            {PolicyTSAChainPEM: pemOf(attackerTSA)},
		"extra root, signer off":  {PolicyCARootsPEM: pemOf(embFulcio, attackerRoot)},
		"extra tsa, ca from file": {PolicyTSAChainPEM: pemOf(attackerTSA), PolicyCARootPaths: []string{trustTestWritePEM(t, pemOf(embFulcio))}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := resolvePolicySignatureTrust(&vo, emb, name != "extra root, signer off")
			require.Error(t, err, "a discovered bundle outside the embedded trust must be refused, not merged")
			assert.True(t, errors.Is(err, errDiscoveredTrustOutsideEmbedded), "want the named refusal, got %v", err)
			assert.False(t, trustTestContains(got.roots, attackerRoot))
			assert.False(t, trustTestContains(got.intermediates, attackerInter))
			assert.False(t, trustTestContains(got.tsaCerts, attackerTSA))
		})
	}
}

// A release build logged in to the platform it was baked from sees discovery
// serve the very certificates it embeds. That must keep verifying, against
// exactly the embedded pool, as it does offline today.
func TestSignatureTrust_DiscoveryMatchingEmbeddedStillVerifies(t *testing.T) {
	emb, embFulcio, embTSA := trustTestEmbedded(t, releaseSigner())
	vo := options.VerifyOptions{PolicyCARootsPEM: pemOf(embFulcio), PolicyTSAChainPEM: pemOf(embTSA)}

	got, err := resolvePolicySignatureTrust(&vo, emb, true)
	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{embFulcio}, got.roots)
	assert.Empty(t, got.intermediates)
	assert.Equal(t, []*x509.Certificate{embTSA}, got.tsaCerts)
	assert.Len(t, got.timestampVerifiers, 1)
}

// With --no-embedded-trust (emb == nil) discovery stays the source, under its
// TOFU pin, exactly as before.
func TestSignatureTrust_DiscoveryWithoutEmbeddedUnchanged(t *testing.T) {
	root, _, rootPEM := trustTestCert(t, "platform root", nil, nil)
	vo := options.VerifyOptions{PolicyCARootsPEM: rootPEM}
	got, err := resolvePolicySignatureTrust(&vo, nil, true)
	require.NoError(t, err)
	assert.True(t, trustTestContains(got.roots, root))
}
