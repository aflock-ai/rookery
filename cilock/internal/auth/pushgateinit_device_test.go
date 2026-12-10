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

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runPushgateInit(t *testing.T, f *fakeEnrollPlatform, params PushgateInitParams) (*DeviceEnrollResult, []string, error) {
	t.Helper()
	isolateConfig(t)
	prev := deviceIntervalUnit
	deviceIntervalUnit = time.Millisecond
	t.Cleanup(func() { deviceIntervalUnit = prev })
	f.t = t
	srv := httptest.NewServer(f)
	f.url = srv.URL
	t.Cleanup(srv.Close)
	var printed []string
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := DevicePushgateInit(ctx, srv.URL, params, func(uc, uri, complete string) {
		printed = append(printed, uc, uri, complete)
	})
	return res, printed, err
}

// echoSetup is a setup request that names only the key digest it was given.
func echoSetup(seen *string) func(string) (json.RawMessage, error) {
	return func(digest string) (json.RawMessage, error) {
		*seen = digest
		return json.Marshal(map[string]any{
			"params": map[string]any{"grants": []map[string]any{{"kind": "agent", "agent_key_sha256": digest}}},
		})
	}
}

func TestPushgateInitRequestNamesTheKeyItWillBeEnrolledWith(t *testing.T) {
	f := &fakeEnrollPlatform{answers: []func(http.ResponseWriter){nil}}
	f.answers[0] = f.deliver
	var digest string
	res, printed, err := runPushgateInit(t, f, PushgateInitParams{Repo: "acme/widgets", TTL: 2 * time.Hour, SetupRequest: echoSetup(&digest)})
	require.NoError(t, err)
	require.NotNil(t, res)

	assert.Equal(t, pushgateInitClientID, f.codeReq["client_id"])
	assert.Equal(t, pushgateInitScope, f.codeReq["scope"])
	var a pushgateInitApproval
	raw, _ := json.Marshal(f.codeReq["approval"])
	require.NoError(t, json.Unmarshal(raw, &a))
	assert.Equal(t, pushgateInitKind, a.Kind)
	assert.Equal(t, "acme/widgets", a.Repo)
	assert.EqualValues(t, 7200, a.TTLSeconds)

	// The grant's digest is the digest of the raw seal key in the same request,
	// so an approval cannot be claimed by an enrollment of another key.
	rawKey, err := base64.RawURLEncoding.DecodeString(a.SealPub)
	require.NoError(t, err)
	sum := sha256.Sum256(rawKey)
	assert.Equal(t, hex.EncodeToString(sum[:]), digest)
	assert.Contains(t, string(a.SetupRequest), digest)

	assert.Equal(t, devTestUserCode, printed[0])
}

func TestPushgateInitStoresThePendingCredentialAndNeverPrintsIt(t *testing.T) {
	f := &fakeEnrollPlatform{answers: []func(http.ResponseWriter){oauthAnswer("authorization_pending"), nil}}
	f.answers[1] = f.deliver
	var digest string
	res, printed, err := runPushgateInit(t, f, PushgateInitParams{Repo: "acme/widgets", SetupRequest: echoSetup(&digest)})
	require.NoError(t, err)
	assert.Equal(t, devTestTenant, res.Cred.TenantID)
	assert.Empty(t, res.Cred.RefreshCredential, "the credential stays in the store, not in the result")
	for _, p := range printed {
		assert.NotContains(t, p, devTestSecret)
		assert.NotContains(t, p, devTestDeviceCode)
	}
	pending, err := LookupDeliveredPendingAgent(*res.Cred)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, devTestSecret, pending.RefreshCredential)
}

func TestPushgateInitRefusesADeliveryForAnotherTenant(t *testing.T) {
	f := &fakeEnrollPlatform{answers: []func(http.ResponseWriter){nil}}
	f.answers[0] = f.deliver
	var digest string
	_, _, err := runPushgateInit(t, f, PushgateInitParams{
		Repo: "acme/widgets", Tenant: "33333333-3333-3333-3333-333333333333", SetupRequest: echoSetup(&digest),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was stored")
}

func TestPushgateInitSendsNothingWhenTheRequestCannotBeBuilt(t *testing.T) {
	f := &fakeEnrollPlatform{}
	_, _, err := runPushgateInit(t, f, PushgateInitParams{Repo: "acme/widgets", SetupRequest: func(string) (json.RawMessage, error) {
		return nil, errors.New("policy file unreadable")
	}})
	require.Error(t, err)
	assert.Nil(t, f.codeReq, "no code was requested")
}

func TestPushgateInitRefusesACleartextPlatform(t *testing.T) {
	isolateConfig(t)
	var digest string
	_, err := DevicePushgateInit(context.Background(), "http://platform.example", PushgateInitParams{SetupRequest: echoSetup(&digest)},
		func(string, string, string) {})
	require.Error(t, err)
	assert.Empty(t, digest, "the request was never built")
}

func TestSealKeySHA256RefusesWhatIsNotAP256Point(t *testing.T) {
	for _, bad := range []string{"", "AAAA", base64.RawURLEncoding.EncodeToString(make([]byte, 64))} {
		_, err := sealKeySHA256(bad)
		assert.Error(t, err, bad)
	}
}
