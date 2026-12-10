// jade:ring local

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

package buildergrant

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// door is a fake platform: one nonce per GET, and the POST answered with status and body once the proof checks.
type door struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	srv    *httptest.Server
	nonce  string
	status int
	body   []byte
	posted bool
}

func newDoor(t *testing.T, status int, body []byte) *door {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	d := &door{t: t, key: key, nonce: "n-1", status: status, body: body}
	d.srv = httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *door) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == PathNonce:
		if r.URL.Query().Get("tenant_id") != tenant || r.URL.Query().Get("registration_id") != reg {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": d.nonce})
	case r.Method == http.MethodPost && r.URL.Path == Path:
		var req map[string]string
		if json.NewDecoder(r.Body).Decode(&req) != nil || len(req) != 4 || req["tenant_id"] != tenant ||
			req["registration_id"] != reg || req["nonce"] != d.nonce || !d.proofOK(req["proof"]) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		d.posted = true
		w.WriteHeader(d.status)
		_, _ = w.Write(d.body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// proofOK is the door's check: this door's typ, the node key's raw r||s signature, and every claim naming this
// request and this door's URL.
func (d *door) proofOK(proof string) bool {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return false
	}
	hdr, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	body, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) != 64 || string(hdr) != `{"alg":"ES256","typ":"node-builder-grant+jwt"}` {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&d.key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return false
	}
	var c struct {
		Nonce          string `json:"nonce"`
		Htm            string `json:"htm"`
		Htu            string `json:"htu"`
		Iat            int64  `json:"iat"`
		RegistrationID string `json:"registration_id"`
	}
	return json.Unmarshal(body, &c) == nil && c.Nonce == d.nonce && c.Htm == http.MethodPost &&
		c.Htu == d.srv.URL+Path && c.RegistrationID == reg && c.Iat == now.Unix()
}

func (d *door) client() *Door {
	return &Door{BaseURL: d.srv.URL, Node: d.key, Tenant: tenant, RegistrationID: reg, Now: func() time.Time { return now }}
}

func TestDoor_ProvesTheNodeKeyAndAnswersTheGrant(t *testing.T) {
	d := newDoor(t, http.StatusOK, []byte(`{"payloadType":"x"}`))
	raw, found, err := d.client().Fetch(context.Background())
	require.NoError(t, err)
	require.True(t, d.posted, "the door admitted the proof")
	require.True(t, found)
	require.JSONEq(t, `{"payloadType":"x"}`, string(raw))
}

func TestDoor_404IsAbsentAndEverythingElseIsAnError(t *testing.T) {
	_, found, err := newDoor(t, http.StatusNotFound, nil).client().Fetch(context.Background())
	require.NoError(t, err)
	require.False(t, found, "404 is a verified absence")

	for _, status := range []int{http.StatusUnauthorized, http.StatusServiceUnavailable, http.StatusBadGateway} {
		_, found, err = newDoor(t, status, []byte(`{}`)).client().Fetch(context.Background())
		require.Error(t, err, status)
		require.False(t, found, status)
	}

	big := newDoor(t, http.StatusOK, make([]byte, 4<<20+1))
	_, _, err = big.client().Fetch(context.Background())
	require.Error(t, err, "an answer over the envelope bound is refused")
}

func TestDoor_RefusesAPlatformInClear(t *testing.T) {
	d := newDoor(t, http.StatusOK, []byte(`{}`))
	c := d.client()
	c.BaseURL = "http://platform.example"
	_, _, err := c.Fetch(context.Background())
	require.Error(t, err)
	require.False(t, d.posted)
}
