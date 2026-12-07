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

package nodevouch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	tenant = "11111111-1111-4111-8111-111111111111"
	reg    = "33333333-3333-4333-8333-333333333333"
	agent  = "22222222-2222-4222-8222-222222222222"
)

func part(t *testing.T, compact string, i int) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[i])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func TestVouch_SignsAProofNamingOneAgentOverThePlatformNonce(t *testing.T) {
	var asked map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = map[string]string{"path": r.URL.Path, "tenant": r.URL.Query().Get("tenant_id"), "reg": r.URL.Query().Get("registration_id")}
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "platform-nonce"})
	}))
	defer srv.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Unix(1_800_000_000, 0)

	v, err := Vouch(context.Background(), nil, srv.URL, tenant, reg, agent, key, now)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"path": PathNonce, "tenant": tenant, "reg": reg}, asked)
	assert.Equal(t, "platform-nonce", v.NodeNonce)
	assert.Equal(t, agent, v.AgentID)
	hdr := part(t, v.NodeProof, 0)
	assert.Equal(t, ProofTyp, hdr["typ"], "a proof for this door only")
	c := part(t, v.NodeProof, 1)
	assert.Equal(t, "platform-nonce", c["nonce"])
	assert.Equal(t, agent, c["agent_id"])
	assert.Equal(t, reg, c["registration_id"])
	assert.Equal(t, "POST", c["htm"])
	assert.Equal(t, srv.URL+"/api/node/agent-binding", c["htu"])
	assert.EqualValues(t, now.Unix(), c["iat"])
}

func TestVouch_RefusesBadIDsAndABrokenNonceDoor(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer down.Close()
	_, err = Vouch(context.Background(), nil, down.URL, tenant, reg, agent, key, time.Now())
	require.ErrorContains(t, err, "HTTP 502")
	for _, bad := range []string{"", "NOT-A-UUID", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"} {
		_, err = Vouch(context.Background(), nil, down.URL, tenant, reg, bad, key, time.Now())
		require.ErrorContains(t, err, "canonical lowercase UUIDs", bad)
	}
}
