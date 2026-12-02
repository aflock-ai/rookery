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
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDoor is the platform's two renewal doors as judge-api implements them
// (judge-api/cmd/server/cmd/node_principal_renewal.go and
// node_principal_renewal_proof.go): it refuses any request the real door
// would, so a test that passes here names the contract, not the client.
type fakeDoor struct {
	t       *testing.T
	srv     *httptest.Server
	nodeKey *ecdsa.PublicKey
	tenant  string
	reg     string
	now     func() time.Time

	mu      sync.Mutex
	nonces  map[string]bool   // issued -> spent
	answers map[string][]byte // proof -> the answer it was given
	bodies  [][]byte          // every renewal body, as received
	nonceN  int
	// commitThen answers the next renewals with this status AFTER minting,
	// the lost answer of section 4b. 0 answers the envelope.
	commitThen []int
	refuseNext int    // answer the next renewals 401 without minting
	tenantOut  string // the tenant the envelope names; "" is the request's
	minted     int
	// suites is discovery's enrollment_seal_suites; nil serves no discovery,
	// as a platform that predates suite 2 lists none.
	suites []int
	// legacyOnly answers suite 0x01 even to a request with seal_kem.
	legacyOnly bool
	// discoveryDown answers discovery 503.
	discoveryDown bool
}

const renewedTo = "7d1c5a52-0000-4000-8000-000000000002"

func newFakeDoor(t *testing.T, key *ecdsa.PublicKey, now func() time.Time) *fakeDoor {
	f := &fakeDoor{t: t, nodeKey: key, tenant: "0b3d1e27-0000-4000-8000-000000000001", reg: "5e9a0c11-0000-4000-8000-000000000003",
		now: now, nonces: map[string]bool{}, answers: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc(PathNonce, f.nonce)
	mux.HandleFunc(Path, f.renew)
	mux.HandleFunc("/.well-known/judge-configuration", f.discovery)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDoor) nonce(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		RegistrationID string `json:"registration_id"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if r.Method != http.MethodPost || dec.Decode(&req) != nil || req.TenantID != f.tenant || req.RegistrationID != f.reg {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.nonceN++
	n := "nonce-" + string(rune('a'+f.nonceN))
	f.nonces[n] = false
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"nonce": n, "expires_at": f.now().Add(time.Minute).UTC().Format(time.RFC3339), "ttl_seconds": 60})
}

func (f *fakeDoor) refuse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"agent_credential_rejected","remediation":"x"}`))
}

func (f *fakeDoor) renew(w http.ResponseWriter, r *http.Request) {
	raw := new(bytes.Buffer)
	_, _ = raw.ReadFrom(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies = append(f.bodies, raw.Bytes())
	var req Request
	dec := json.NewDecoder(bytes.NewReader(raw.Bytes()))
	dec.DisallowUnknownFields()
	if r.Method != http.MethodPost || dec.Decode(&req) != nil || req.Nonce == "" || req.Proof == "" || req.SealPub == "" || req.State == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if f.refuseNext > 0 {
		f.refuseNext--
		f.refuse(w)
		return
	}
	iat, ok := f.verify(req)
	if !ok {
		f.refuse(w)
		return
	}
	answer, retry := f.answers[req.Proof]
	if !retry {
		if spent, issued := f.nonces[req.Nonce]; !issued || spent || f.now().Sub(iat) > time.Minute || iat.After(f.now().Add(5*time.Second)) {
			f.refuse(w)
			return
		}
		f.nonces[req.Nonce] = true
		answer = f.envelope(req)
		f.answers[req.Proof] = answer
		f.minted++
	}
	if len(f.commitThen) > 0 {
		status := f.commitThen[0]
		f.commitThen = f.commitThen[1:]
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(answer)
}

// verify is the door's proof check: header exactly alg ES256 and typ, the
// node key's signature, and every claim naming this request.
func (f *fakeDoor) verify(req Request) (time.Time, bool) {
	parts := strings.Split(req.Proof, ".")
	if len(parts) != 3 || req.TenantID != f.tenant || req.RegistrationID != f.reg {
		return time.Time{}, false
	}
	var header map[string]string
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if json.Unmarshal(hb, &header) != nil || len(header) != 2 || header["alg"] != "ES256" || header["typ"] != ProofTyp {
		return time.Time{}, false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(f.nodeKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return time.Time{}, false
	}
	var c struct {
		Nonce          string `json:"nonce"`
		Htm            string `json:"htm"`
		Htu            string `json:"htu"`
		Iat            *int64 `json:"iat"`
		RegistrationID string `json:"registration_id"`
		AgentID        string `json:"agent_id"`
		SealPubSHA256  string `json:"seal_pub_sha256"`
	}
	pb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sealSum := sha256.Sum256([]byte(req.SealPub))
	if json.Unmarshal(pb, &c) != nil || c.Iat == nil || c.Nonce != req.Nonce || c.Htm != http.MethodPost ||
		c.Htu != f.srv.URL+Path || c.RegistrationID != req.RegistrationID || c.AgentID != req.AgentID ||
		c.SealPubSHA256 != hex.EncodeToString(sealSum[:]) {
		return time.Time{}, false
	}
	return time.Unix(*c.Iat, 0), true
}

// envelope seals a fresh credential to the request's seal key, with its
// state as additional data: judge-api's device.SealRenewal.
func (f *fakeDoor) envelope(req Request) []byte {
	if req.SealKEM != "" && !f.legacyOnly {
		return f.envelopeHybrid(req)
	}
	peerBytes, err := base64.RawURLEncoding.DecodeString(req.SealPub)
	if err != nil {
		f.t.Fatal(err)
	}
	peer, err := ecdh.P256().NewPublicKey(peerBytes)
	if err != nil {
		f.t.Fatal(err)
	}
	eph, _ := ecdh.P256().GenerateKey(rand.Reader)
	shared, _ := eph.ECDH(peer)
	key, _ := hkdf.Key(sha256.New, shared, nil, "cilock/agent-enroll/v1", 32)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	sealed := make([]byte, aead.NonceSize(), aead.NonceSize()+64)
	_, _ = rand.Read(sealed)
	sealed = aead.Seal(sealed, sealed, []byte("credential-for-"+renewedTo), []byte(req.State))
	tenant := f.tenantOut
	if tenant == "" {
		tenant = req.TenantID
	}
	b, _ := json.Marshal(map[string]any{
		"tenant_id": tenant, "agent_id": renewedTo, "display_name": "node host-1",
		"expires_at": f.now().Add(8 * time.Hour).UTC(), "ephemeral_pub": base64.RawURLEncoding.EncodeToString(eph.PublicKey().Bytes()),
		"sealed_credential": base64.RawURLEncoding.EncodeToString(sealed),
	})
	return b
}

type harness struct {
	door    *fakeDoor
	key     *ecdsa.PrivateKey
	r       *Renewer
	clock   time.Time
	agentID string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{key: key, clock: time.Now().Truncate(time.Second), agentID: "3f6e2b90-0000-4000-8000-000000000004"}
	h.door = newFakeDoor(t, &key.PublicKey, func() time.Time { return h.clock })
	h.r = &Renewer{BaseURL: h.door.srv.URL, HTTP: h.door.srv.Client(), Now: func() time.Time { return h.clock }}
	return h
}

func (h *harness) renew(t *testing.T) (*Renewed, error) {
	t.Helper()
	return h.r.Renew(t.Context(), h.key, h.door.tenant, h.door.reg, h.agentID)
}

// The node proves the renewal with its registered key, names exactly what the
// door checks, and opens the successor's credential with its own seal key.
func TestRenewProvesWithTheNodeKeyAndOpensTheSuccessor(t *testing.T) {
	h := newHarness(t)
	got, err := h.renew(t)
	if err != nil {
		t.Fatal(err)
	}
	if got.AgentID != renewedTo || got.TenantID != h.door.tenant || got.Credential != "credential-for-"+renewedTo {
		t.Fatalf("renewed %+v", got)
	}
	if !got.ExpiresAt.Equal(h.clock.Add(8 * time.Hour)) {
		t.Fatalf("expires_at %v", got.ExpiresAt)
	}
	if h.door.minted != 1 || h.door.nonceN != 1 {
		t.Fatalf("minted %d with %d nonces", h.door.minted, h.door.nonceN)
	}
}

// Section 4b: an answer lost after the platform committed is asked for again
// with the same bytes, which the platform answers from what it stored.
func TestALostAnswerIsAskedForAgainWithTheSameBytes(t *testing.T) {
	// StatusOK: the platform committed and an intermediary answered 200 with
	// a body that does not open; nothing was delivered, so it decided nothing.
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			h := newHarness(t)
			h.door.commitThen = []int{status}
			if _, err := h.renew(t); err == nil || errors.Is(err, ErrRefused) {
				t.Fatalf("a lost answer reported %v", err)
			}
			h.clock = h.clock.Add(9 * time.Minute) // past the proof's iat window, inside the activation window
			got, err := h.renew(t)
			if err != nil {
				t.Fatal(err)
			}
			if got.Credential != "credential-for-"+renewedTo || h.door.minted != 1 || h.door.nonceN != 1 {
				t.Fatalf("minted %d with %d nonces: %+v", h.door.minted, h.door.nonceN, got)
			}
			if len(h.door.bodies) != 2 || !bytes.Equal(h.door.bodies[0], h.door.bodies[1]) {
				t.Fatalf("the retry did not resend the request byte for byte:\n%s\n%s", h.door.bodies[0], h.door.bodies[1])
			}
		})
	}
}

// A 401 that is not the platform's own verdict (a proxy's, say) decides
// nothing, so the request is kept for the retry.
func TestAnUnattributedRefusalKeepsTheRequest(t *testing.T) {
	h := newHarness(t)
	h.door.commitThen = []int{http.StatusUnauthorized} // bare 401 after minting: not the door's body
	if _, err := h.renew(t); err == nil || errors.Is(err, ErrRefused) {
		t.Fatalf("a bare 401 reported %v", err)
	}
	if _, err := h.renew(t); err != nil {
		t.Fatal(err)
	}
	if h.door.nonceN != 1 || !bytes.Equal(h.door.bodies[0], h.door.bodies[1]) {
		t.Fatalf("%d nonces; the retry was not the same request", h.door.nonceN)
	}
}

// The platform's refusal is definitive: the request is dropped, and the next
// renewal is a new one with a new nonce.
func TestTheDoorsRefusalDropsTheRequest(t *testing.T) {
	h := newHarness(t)
	h.door.refuseNext = 1
	if _, err := h.renew(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("want ErrRefused, got %v", err)
	}
	if _, err := h.renew(t); err != nil {
		t.Fatal(err)
	}
	if h.door.nonceN != 2 || bytes.Equal(h.door.bodies[0], h.door.bodies[1]) {
		t.Fatalf("%d nonces; a refused request was sent again", h.door.nonceN)
	}
}

// The kept request is for one principal and one window: past the successor's
// activation window, or for another principal, a renewal starts over.
func TestAKeptRequestIsForOnePrincipalAndOneWindow(t *testing.T) {
	cases := map[string]func(h *harness){
		"the window passed":    func(h *harness) { h.clock = h.clock.Add(RetryWindow) },
		"another principal":    func(h *harness) { h.agentID = "3f6e2b90-0000-4000-8000-000000000005" },
		"another platform URL": func(h *harness) { h.r.BaseURL = strings.Replace(h.r.BaseURL, "127.0.0.1", "localhost", 1) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.door.commitThen = []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable}
			_, _ = h.renew(t)
			change(h)
			_, _ = h.renew(t)
			if h.door.nonceN != 2 || bytes.Equal(h.door.bodies[0], h.door.bodies[1]) {
				t.Fatalf("%d nonces; the kept request was resent", h.door.nonceN)
			}
		})
	}
}

// The answer must name the request's tenant and a new principal, and open
// with the request's seal key; anything else is refused and not stored.
func TestAnAnswerThatIsNotThisRenewalIsRefused(t *testing.T) {
	h := newHarness(t)
	h.door.tenantOut = "0b3d1e27-0000-4000-8000-0000000000ff"
	if _, err := h.renew(t); err == nil {
		t.Fatal("an answer for another tenant was accepted")
	}

	h = newHarness(t)
	h.agentID = renewedTo // the answer would name the principal being renewed
	if _, err := h.renew(t); err == nil {
		t.Fatal("an answer naming the renewed principal itself was accepted")
	}
}

// Only https, or http to loopback, carries a renewal.
func TestAPlainHTTPPlatformIsRefused(t *testing.T) {
	h := newHarness(t)
	h.r.BaseURL = "http://platform.example.test"
	if _, err := h.renew(t); err == nil {
		t.Fatal("a renewal went to a plain-http platform")
	}
	if h.door.nonceN != 0 {
		t.Fatal("a nonce was asked for over plain http")
	}
}
