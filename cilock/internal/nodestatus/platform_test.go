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

//go:build unix

// jade:ring local

package nodestatus

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	selfTenant = "7d4a3c1e-0000-4000-8000-000000000001"
	selfKey    = "kk22"
	selfGitoid = "abc123"
)

var selfState = &nodeenroll.State{TenantID: selfTenant, RegistrationGitoid: selfGitoid}

// selfServer answers every proof that verifies under key with answer; it
// records how many requests reached it.
func selfServer(t *testing.T, key *ecdsa.PrivateKey, answer func(w http.ResponseWriter, c nodeevidence.NodeSelfClaims)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		parts := strings.Split(r.Header.Get(nodeevidence.HeaderNodeProof), ".")
		if !assert.Len(t, parts, 3) {
			return
		}
		head, _ := base64.RawURLEncoding.DecodeString(parts[0])
		assert.JSONEq(t, `{"alg":"ES256","typ":"`+nodeevidence.NodeProofTyp+`"}`, string(head))
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		assert.True(t, ecdsa.Verify(&key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])))
		var c nodeevidence.NodeSelfClaims
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		assert.NoError(t, json.Unmarshal(payload, &c))
		assert.Equal(t, srv.URL+nodeevidence.PathRegistrationSelf, c.Htu)
		assert.Equal(t, [4]string{http.MethodGet, selfTenant, selfKey, r.URL.Query().Get("key_sha256")},
			[4]string{c.Htm, c.TenantID, c.KeySHA256, selfKey})
		assert.WithinDuration(t, time.Now(), time.Unix(c.Iat, 0), 5*time.Second)
		answer(w, c)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func answerJSON(v any) func(http.ResponseWriter, nodeevidence.NodeSelfClaims) {
	return func(w http.ResponseWriter, _ nodeevidence.NodeSelfClaims) { _ = json.NewEncoder(w).Encode(v) }
}

func answerStatus(code int) func(http.ResponseWriter, nodeevidence.NodeSelfClaims) {
	return func(w http.ResponseWriter, _ nodeevidence.NodeSelfClaims) { w.WriteHeader(code) }
}

func signingTPM(t *testing.T) (fakeTPM, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpm := goodTPM
	tpm.signer = k
	return tpm, k
}

var loadedKey = describe(IDNodeKey, StateLoaded, []Item{{keySHA256, selfKey}})

func askPlatform(ctx context.Context, url string, tpm TPM, st *nodeenroll.State, key Fact) Fact {
	return PlatformFact(ctx, PlatformAsk{PlatformURL: url, TPM: tpm, Read: NewSelfRead(url)}, st, key)
}

func TestPlatformFactReadsTheAnswer(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	ok := func(state string) nodeevidence.RegistrationSelf {
		return nodeevidence.RegistrationSelf{State: state, TenantID: selfTenant, KeySHA256: selfKey, RegistrationGitoid: selfGitoid}
	}
	other := ok(nodeevidence.SelfLive)
	other.RegistrationGitoid = "fff"
	otherTenant, otherKey := ok(nodeevidence.SelfLive), ok(nodeevidence.SelfLive)
	otherTenant.TenantID, otherKey.KeySHA256 = "7d4a3c1e-0000-4000-8000-000000000002", "kk33"
	revoked := ok(nodeevidence.SelfRevoked)
	revoked.RevokedAt = &past
	cases := map[string]struct {
		answer func(http.ResponseWriter, nodeevidence.NodeSelfClaims)
		state  string
		why    string
	}{
		"live":              {answerJSON(ok(nodeevidence.SelfLive)), StateLive, ""},
		"another gitoid":    {answerJSON(other), StateDiffers, "node.json records registration " + selfGitoid},
		"another tenant":    {answerJSON(otherTenant), StateDiffers, "not this node's"},
		"another key":       {answerJSON(otherKey), StateDiffers, "not this node's"},
		"revoked":           {answerJSON(revoked), StateRevoked, ""},
		"expired":           {answerJSON(ok(nodeevidence.SelfExpired)), StateExpired, ""},
		"pending":           {answerJSON(ok(nodeevidence.SelfPending)), StatePending, ""},
		"a state not known": {answerJSON(ok("registered")), StateUnknown, `"registered"`},
		"not provable":      {answerStatus(http.StatusUnauthorized), StateUnknown, "knows no registration this key can prove"},
		"not found":         {answerStatus(http.StatusNotFound), StateUnknown, "HTTP 404"},
		"unavailable":       {answerStatus(http.StatusServiceUnavailable), StateUnknown, "HTTP 503"},
		"forbidden":         {answerStatus(http.StatusForbidden), StateUnknown, "HTTP 403"},
		"not json":          {func(w http.ResponseWriter, _ nodeevidence.NodeSelfClaims) { _, _ = w.Write([]byte("<html>")) }, StateUnknown, "does not decode"},
		"oversized": {func(w http.ResponseWriter, _ nodeevidence.NodeSelfClaims) {
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxSelfAnswer+1))
		}, StateUnknown, "larger than"},
		"redirect not followed": {func(w http.ResponseWriter, _ nodeevidence.NodeSelfClaims) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusFound)
		}, StateUnknown, "HTTP 302"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tpm, k := signingTPM(t)
			srv, hits := selfServer(t, k, tc.answer)
			f := askPlatform(context.Background(), srv.URL, tpm, selfState, loadedKey)
			require.Equal(t, tc.state, f.State, f.Why)
			require.Contains(t, f.Why, tc.why)
			require.EqualValues(t, 1, hits.Load())
		})
	}
}

// A live answer's revocation epoch is shown as read: absent (an older
// platform) is "not reported", never 0, and 0 is 0 (#15161). The fact's
// state and the verdict do not depend on it.
func TestPlatformFactShowsTheRevocationEpoch(t *testing.T) {
	epoch := func(n int64) *int64 { return &n }
	cases := map[string]struct {
		epoch *int64
		want  string
	}{
		"absent": {nil, "not reported"},
		"zero":   {epoch(0), "0"},
		"seven":  {epoch(7), "7"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tpm, k := signingTPM(t)
			srv, _ := selfServer(t, k, answerJSON(nodeevidence.RegistrationSelf{State: nodeevidence.SelfLive,
				TenantID: selfTenant, KeySHA256: selfKey, RegistrationGitoid: selfGitoid, RevocationEpoch: tc.epoch}))
			f := askPlatform(context.Background(), srv.URL, tpm, selfState, loadedKey)
			require.Equal(t, StateLive, f.State, f.Why)
			require.Equal(t, tc.want, evidenceValue(f, itemEpoch))
			require.Equal(t, "Ready to launch. The platform holds this registration live.", verdict([]Fact{f}))
		})
	}
	// The decoder keeps absent apart from 0.
	var got nodeevidence.RegistrationSelf
	require.NoError(t, json.Unmarshal([]byte(`{"state":"live"}`), &got))
	require.Nil(t, got.RevocationEpoch)
	require.NoError(t, json.Unmarshal([]byte(`{"state":"live","revocation_epoch":0}`), &got))
	require.NotNil(t, got.RevocationEpoch)
	require.EqualValues(t, 0, *got.RevocationEpoch)
}

// Nothing is sent when the question cannot be asked honestly, and every such
// case is unknown with its reason.
func TestPlatformFactAsksNothingItCannotSign(t *testing.T) {
	tpm, k := signingTPM(t)
	srv, hits := selfServer(t, k, answerJSON(nodeevidence.RegistrationSelf{State: nodeevidence.SelfLive}))
	broken := tpm
	broken.signErr = errors.New("permission denied")
	cases := map[string]struct {
		ask  PlatformAsk
		st   *nodeenroll.State
		key  Fact
		want string
	}{
		"offline":           {PlatformAsk{Offline: true, TPM: tpm}, selfState, loadedKey, "not asked (--offline)"},
		"no node.json":      {PlatformAsk{TPM: tpm}, nil, loadedKey, "no completed registration"},
		"no tenant":         {PlatformAsk{TPM: tpm}, &nodeenroll.State{RegistrationGitoid: selfGitoid}, loadedKey, "no completed registration"},
		"no TPM":            {PlatformAsk{}, selfState, loadedKey, "needs root"},
		"key not loaded":    {PlatformAsk{TPM: tpm}, selfState, describe(IDNodeKey, StateLoadFailed, nil), "needs root"},
		"key unreadable":    {PlatformAsk{TPM: tpm}, selfState, unknown(IDNodeKey, errNoTPM), "needs root"},
		"signer refuses":    {PlatformAsk{TPM: broken}, selfState, loadedKey, "needs root): permission denied"},
		"cleartext refused": {PlatformAsk{TPM: tpm, PlatformURL: "http://platform.example"}, selfState, loadedKey, "must be https"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.ask.PlatformURL == "" {
				tc.ask.PlatformURL = srv.URL
			}
			tc.ask.Read = NewSelfRead(tc.ask.PlatformURL)
			f := PlatformFact(context.Background(), tc.ask, tc.st, tc.key)
			require.Equal(t, StateUnknown, f.State)
			require.Contains(t, f.Why, tc.want)
		})
	}
	require.Zero(t, hits.Load(), "no request was sent")
}

func TestPlatformFactTimesOut(t *testing.T) {
	tpm, k := signingTPM(t)
	// The handler stalls past the client's deadline, then returns as soon as
	// the test ends. Registered after selfServer, the release runs first in
	// cleanup's LIFO order, so srv.Close does not wait out the stall.
	release := make(chan struct{})
	srv, _ := selfServer(t, k, func(_ http.ResponseWriter, _ nodeevidence.NodeSelfClaims) {
		select {
		case <-release:
		case <-time.After(2 * time.Second):
		}
	})
	t.Cleanup(func() { close(release) })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f := askPlatform(ctx, srv.URL, tpm, selfState, loadedKey)
	require.Equal(t, StateUnknown, f.State)
	require.Contains(t, f.Why, "deadline exceeded")
}

// The platform fact is asked from the same node.json snapshot and node key
// fact TPMFacts read, and an unreadable node.json is never asked about.
func TestTPMFactsAskTheSameSnapshot(t *testing.T) {
	var gotSt *nodeenroll.State
	var gotKey Fact
	ask := func(st *nodeenroll.State, key Fact) Fact {
		gotSt, gotKey = st, key
		return describe(IDPlatform, StateLive, nil)
	}
	m := byID(t, TPMFactsAsking("/dev/tpmrm0", goodTPM, nil, stateDir(t, selfState), ask))
	require.Equal(t, StateLive, m[IDPlatform].State)
	require.Equal(t, selfGitoid, gotSt.RegistrationGitoid)
	require.Equal(t, IDNodeKey, gotKey.ID)
	TPMFactsAsking("/dev/tpmrm0", goodTPM, nil, stateDir(t, nil), ask)
	require.Nil(t, gotSt)
}

func TestVerdictNamesThePlatformAnswer(t *testing.T) {
	ready := []Fact{describe(IDTPM, StatePresent, nil), describe(IDRegistration, StateRecorded, nil)}
	for _, tc := range []struct {
		platform Fact
		want     string
	}{
		{describe(IDPlatform, StateLive, nil), "Ready to launch. The platform holds this registration live."},
		{unknown(IDPlatform, errOffline), "Ready to launch. The platform could not confirm the registration: not asked (--offline)"},
		{describe(IDPlatform, StateRevoked, nil), "Not ready: 1 part is not in place."},
		{describe(IDPlatform, StateDiffers, nil), "Not ready: 1 part is not in place."},
	} {
		require.Equal(t, tc.want, verdict(append(append([]Fact{}, ready...), tc.platform)))
	}
}
