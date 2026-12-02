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

package noderenew

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// discovery serves enrollment_seal_suites, or 404 for a platform with none.
func (f *fakeDoor) discovery(w http.ResponseWriter, _ *http.Request) {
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
	_ = json.NewEncoder(w).Encode(map[string]any{"enrollment_seal_suites": suites})
}

// envelopeHybrid is judge-api's suite 0x02 seal (nodeseal_hybrid.go).
func (f *fakeDoor) envelopeHybrid(req Request) []byte {
	raw, err := base64.RawURLEncoding.DecodeString(req.SealKEM)
	if err != nil {
		f.t.Fatal(err)
	}
	pk, err := hpke.MLKEM768P256().NewPublicKey(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("cilock/agent-enroll/v2"))
	if err != nil {
		f.t.Fatal(err)
	}
	ct, err := s.Seal([]byte(req.State), []byte("credential-for-"+renewedTo))
	if err != nil {
		f.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"tenant_id": req.TenantID, "agent_id": renewedTo, "display_name": "node host-1",
		"expires_at": f.now().Add(8 * time.Hour).UTC(), "ephemeral_pub": base64.RawURLEncoding.EncodeToString(append([]byte{2}, enc...)),
		"sealed_credential": base64.RawURLEncoding.EncodeToString(ct),
	})
	return b
}

func (h *harness) lastRequest(t *testing.T) Request {
	t.Helper()
	var req Request
	if err := json.Unmarshal(h.door.bodies[len(h.door.bodies)-1], &req); err != nil {
		t.Fatal(err)
	}
	return req
}

// #24618: where discovery lists suite 2, the request carries seal_kem over the
// very seal_pub the proof signs, and the 0x02 answer opens.
func TestRenewOffersTheHybridSealWhereDiscoveryListsIt(t *testing.T) {
	h := newHarness(t)
	h.door.suites = []int{1, 2}
	got, err := h.renew(t)
	if err != nil {
		t.Fatal(err)
	}
	if got.Credential != "credential-for-"+renewedTo {
		t.Fatalf("credential %q", got.Credential)
	}
	req := h.lastRequest(t)
	kem, _ := base64.RawURLEncoding.DecodeString(req.SealKEM)
	pub, _ := base64.RawURLEncoding.DecodeString(req.SealPub)
	if len(kem) != 1184+65 || !bytes.Equal(kem[1184:], pub) {
		t.Fatalf("seal_kem is %d bytes or not over seal_pub", len(kem))
	}
}

// New client, old platform: no discovery listing suite 2 (none at all, or
// only suite 1) sends no seal_kem, which an old door would refuse, and the
// 0x01 answer opens.
func TestRenewSendsNoSealKEMToAPlatformWithoutSuite2(t *testing.T) {
	for _, suites := range [][]int{nil, {1}} {
		h := newHarness(t)
		h.door.suites = suites
		if _, err := h.renew(t); err != nil {
			t.Fatalf("suites %v: %v", suites, err)
		}
		if req := h.lastRequest(t); req.SealKEM != "" {
			t.Fatalf("suites %v: seal_kem sent", suites)
		}
	}
}

// A discovery fetch that fails is not the platform saying "suite 1": reading
// it so would let whoever can break that one fetch strip seal_kem. Nothing is
// asked for, no nonce spent, and the next call tries again.
func TestRenewAsksForNothingWhenDiscoveryFails(t *testing.T) {
	h := newHarness(t)
	h.door.discoveryDown = true
	if _, err := h.renew(t); err == nil {
		t.Fatal("renewed without knowing the seal suites")
	}
	if h.door.nonceN != 0 || len(h.door.bodies) != 0 || h.r.kept != nil {
		t.Fatalf("asked anyway: %d nonces, %d renewals", h.door.nonceN, len(h.door.bodies))
	}
	h.door.discoveryDown, h.door.suites = false, []int{1, 2}
	if _, err := h.renew(t); err != nil {
		t.Fatal(err)
	}
	if h.lastRequest(t).SealKEM == "" {
		t.Fatal("no seal_kem once discovery answers")
	}
}

// A door that took seal_kem and still answered 0x01 is a downgrade: nothing
// opens, and the request is kept as for any answer that does not open.
func TestRenewRefusesASuite1AnswerAfterOfferingSuite2(t *testing.T) {
	h := newHarness(t)
	h.door.suites = []int{1, 2}
	h.door.legacyOnly = true
	if got, err := h.renew(t); err == nil {
		t.Fatalf("a downgraded answer opened: %+v", got)
	}
	if h.r.kept == nil {
		t.Fatal("the request was dropped")
	}
}
