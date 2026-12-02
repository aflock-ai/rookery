// Copyright 2026 TestifySec, Inc.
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

// jade:ring local

package nodeapprove

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func (f *fakePlatform) discovery(w http.ResponseWriter) {
	f.mu.Lock()
	suites, down := f.suites, f.discoveryDown
	f.mu.Unlock()
	if down {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
		return
	}
	if suites == nil {
		http.NotFound(w, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enrollment_seal_suites": suites})
}

// sealHybridTo is judge-api's suite 0x02 seal (nodeseal_hybrid.go).
func sealHybridTo(t *testing.T, sealKEMB64, state, plaintext string) (eph, sealed string) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(sealKEMB64)
	require.NoError(t, err)
	pk, err := hpke.MLKEM768P256().NewPublicKey(raw)
	require.NoError(t, err)
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("cilock/agent-enroll/v2"))
	require.NoError(t, err)
	ct, err := s.Seal([]byte(state), []byte(plaintext))
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(append([]byte{2}, enc...)), base64.RawURLEncoding.EncodeToString(ct)
}

// sealingSuite delivers a principal the way judge-api does: suite 0x02 when
// the code request carried seal_kem (unless legacyOnly), else 0x01.
func (r *rig) sealingSuite(t *testing.T, plaintext string, legacyOnly bool) {
	t.Helper()
	r.f.deliver = func(code map[string]any) map[string]any {
		approval := code["approval"].(map[string]any)
		state := approval["state"].(string)
		var eph, sealed string
		if kem, ok := approval["seal_kem"].(string); ok && !legacyOnly {
			eph, sealed = sealHybridTo(t, kem, state, plaintext)
		} else {
			eph, sealed = sealTo(t, approval["seal_pub"].(string), state, plaintext)
		}
		return map[string]any{"agent_id": "agent-7", "display_name": "node build-01", "expires_at": "2026-10-23T12:00:00Z",
			"ephemeral_pub": eph, "sealed_credential": sealed, "user_id": "u-1", "email": "admin@example.com"}
	}
}

// #24618: where discovery lists suite 2 the approval request carries seal_kem
// over seal_pub, and the 0x02 credential opens.
func TestWaitOffersTheHybridSealWhereDiscoveryListsIt(t *testing.T) {
	r := newRig(t, pending, approved)
	r.f.suites = []int{1, 2}
	r.sealingSuite(t, "refresh-credential", false)
	a, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, "refresh-credential", a.Credential)
	approval := r.f.lastCode["approval"].(map[string]any)
	kem, err := base64.RawURLEncoding.DecodeString(approval["seal_kem"].(string))
	require.NoError(t, err)
	pub, err := base64.RawURLEncoding.DecodeString(approval["seal_pub"].(string))
	require.NoError(t, err)
	require.Len(t, kem, 1184+65)
	require.True(t, bytes.Equal(kem[1184:], pub), "seal_kem's P-256 half is seal_pub")
}

// New client, old platform: without suite 2 in discovery no seal_kem is sent
// (an old door refuses the field), and the 0x01 credential opens.
func TestWaitSendsNoSealKEMToAPlatformWithoutSuite2(t *testing.T) {
	for _, suites := range [][]int{nil, {1}} {
		r := newRig(t, pending, approved)
		r.f.suites = suites
		r.sealingSuite(t, "refresh-credential", false)
		a, err := r.wait(context.Background())
		require.NoError(t, err, "suites %v", suites)
		require.Equal(t, "refresh-credential", a.Credential)
		require.NotContains(t, r.f.lastCode["approval"], "seal_kem", "suites %v", suites)
	}
}

// A discovery fetch that fails is not the platform saying "suite 1": no
// approval code is asked for, so no credential can be sealed P-256 only.
func TestWaitAsksForNoCodeWhenDiscoveryFails(t *testing.T) {
	r := newRig(t, pending, approved)
	r.f.discoveryDown = true
	r.sealingSuite(t, "refresh-credential", false)
	a, err := r.wait(context.Background())
	require.Error(t, err)
	require.Nil(t, a)
	require.Zero(t, r.f.codes, "no code requested")
}

// A platform that took seal_kem and answered 0x01 delivered nothing this run
// accepts: the downgrade is refused and nothing is stored.
func TestWaitRefusesASuite1AnswerAfterOfferingSuite2(t *testing.T) {
	r := newRig(t, pending, approved)
	r.f.suites = []int{1, 2}
	r.sealingSuite(t, "refresh-credential", true)
	a, err := r.wait(context.Background())
	require.Error(t, err)
	require.Nil(t, a)
}
