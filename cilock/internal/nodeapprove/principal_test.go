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
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// sealTo is the platform's half, written from the scheme rather than calling
// the opener: ECDH P-256 with a one-time key, HKDF-SHA256 with the
// agent-enroll info string, AES-256-GCM with the request's state as AAD,
// nonce||ciphertext, all base64url without padding.
func sealTo(t *testing.T, recipientB64, state, plaintext string) (eph, sealed string) {
	t.Helper()
	pubBytes, err := base64.RawURLEncoding.DecodeString(recipientB64)
	require.NoError(t, err)
	peer, err := ecdh.P256().NewPublicKey(pubBytes)
	require.NoError(t, err)
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	shared, err := k.ECDH(peer)
	require.NoError(t, err)
	key, err := hkdf.Key(sha256.New, shared, nil, "cilock/agent-enroll/v1", 32)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, aead.NonceSize())
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	ct := aead.Seal(append([]byte{}, nonce...), nonce, []byte(plaintext), []byte(state))
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), base64.RawURLEncoding.EncodeToString(ct)
}

// sealing makes the fake platform deliver a principal sealed to whatever the
// last code request asked for, the way the first 200 of §3 does.
func (r *rig) sealing(t *testing.T, plaintext string) {
	t.Helper()
	r.f.deliver = func(code map[string]any) map[string]any {
		approval := code["approval"].(map[string]any)
		eph, sealed := sealTo(t, approval["seal_pub"].(string), approval["state"].(string), plaintext)
		return map[string]any{"agent_id": "agent-7", "display_name": "node build-01", "expires_at": "2026-10-23T12:00:00Z",
			"ephemeral_pub": eph, "sealed_credential": sealed, "user_id": "u-1", "email": "admin@example.com"}
	}
}

// The request asks for the principal with agent enrollment's fields, and the
// credential the platform sealed to this run opens here and nowhere else.
func TestWaitOpensThePrincipalSealedToThisRun(t *testing.T) {
	r := newRig(t, pending, approved)
	r.sealing(t, "refresh-credential")
	a, err := r.wait(context.Background())
	require.NoError(t, err)
	approval := r.f.lastCode["approval"].(map[string]any)
	pub, err := base64.RawURLEncoding.DecodeString(approval["seal_pub"].(string))
	require.NoError(t, err)
	require.Len(t, pub, 65, "an uncompressed P-256 point")
	require.GreaterOrEqual(t, len(approval["state"].(string)), 16)
	require.Equal(t, "node build-01", approval["name"])
	require.EqualValues(t, 28800, approval["ttl_seconds"])
	require.NotContains(t, approval, "repo", "no repository hint, no field")
	require.Equal(t, "refresh-credential", a.Credential)
	require.Equal(t, "agent-7", a.AgentID)
	require.Empty(t, a.SealedCredential, "the ciphertext is dropped once opened")
}

// A resumed run never held the key, so it cannot open the credential: it
// learns the verdict and reports no credential, rather than failing.
func TestWaitResumedCannotOpenThePrincipal(t *testing.T) {
	r := newRig(t, pending, pending, approved)
	r.sealing(t, "refresh-credential")
	ctx, cancel := context.WithCancel(context.Background())
	r.c.After = func(d time.Duration) <-chan time.Time {
		if len(r.clk.waits) == 1 {
			cancel()
		}
		return r.clk.After(d)
	}
	_, err := r.wait(ctx)
	require.ErrorIs(t, err, context.Canceled)

	r.c.After = r.clk.After
	a, err := r.wait(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, r.f.codes, "resumed")
	require.Equal(t, "agent-7", a.AgentID)
	require.Empty(t, a.Credential, "only the run that asked can open the seal")
}

func TestWaitRefusesAPrincipalThatDoesNotOpenOrIsUnnamed(t *testing.T) {
	r := newRig(t, approved)
	r.f.deliver = func(code map[string]any) map[string]any {
		approval := code["approval"].(map[string]any)
		eph, sealed := sealTo(t, approval["seal_pub"].(string), "another ceremony's state", "x")
		return map[string]any{"agent_id": "agent-7", "ephemeral_pub": eph, "sealed_credential": sealed}
	}
	a, err := r.wait(context.Background())
	require.Nil(t, a)
	require.ErrorContains(t, err, "could not be opened; nothing was stored")
	require.False(t, r.hasPending(t), "a refused delivery ends this request")

	r = newRig(t, approved)
	r.sealing(t, "refresh-credential")
	inner := r.f.deliver
	r.f.deliver = func(code map[string]any) map[string]any { d := inner(code); d["agent_id"] = ""; return d }
	a, err = r.wait(context.Background())
	require.Nil(t, a)
	require.ErrorContains(t, err, "without naming the principal")
}

// A principal the platform would refuse is refused before any request.
func TestWaitChecksThePrincipalRequestFirst(t *testing.T) {
	for name, ag := range map[string]AgentRequest{
		"no name":       {Name: "", TTLSeconds: 28800},
		"long name":     {Name: strings.Repeat("a", 129), TTLSeconds: 28800},
		"control":       {Name: "node\x1b[2J", TTLSeconds: 28800},
		"short ttl":     {Name: "node", TTLSeconds: 899},
		"long ttl":      {Name: "node", TTLSeconds: 604801},
		"long repo":     {Name: "node", Repo: strings.Repeat("r", 201), TTLSeconds: 28800},
		"zero ttl":      {Name: "node"},
		"invalid utf-8": {Name: "node\xff", TTLSeconds: 28800},
		// The server's plainText refuses format (Cf) characters too, and
		// holds the repository hint to the same rules (Codex on #15035).
		"format char":         {Name: "node\u202ebuild", TTLSeconds: 28800},
		"zero-width name":     {Name: "no\u200bde", TTLSeconds: 28800},
		"control in repo":     {Name: "node", Repo: "o/r\n", TTLSeconds: 28800},
		"format char in repo": {Name: "node", Repo: "o/\u202er", TTLSeconds: 28800},
		"invalid utf-8 repo":  {Name: "node", Repo: "o/r\xff", TTLSeconds: 28800},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, approved)
			r.ev.Agent = ag
			_, err := r.wait(context.Background())
			require.Error(t, err)
			require.Zero(t, r.f.codes)
		})
	}
}
