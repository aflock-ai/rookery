// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A fake of judge-api's device-bound exchange
// (cmd/server/cmd/handlers_agent_exchange_device.go): it issues single-use
// nonces, verifies the proof against the key it holds (never one the proof
// names), checks the five claims and the window, and answers every refusal
// with the uniform 401 the real handler writes.
type fakeDevicePlatform struct {
	t   *testing.T
	pub *ecdsa.PublicKey
	srv *httptest.Server

	// publicBase is the base URL whose scheme and host an htu must name;
	// empty means the server's own URL.
	publicBase string
	// issueSpent issues a nonce that was already redeemed; issueExpired one
	// that is past its 60 seconds.
	issueSpent, issueExpired    bool
	nonceStatus, exchangeStatus int
	nonceBody                   string

	nonces       map[string]time.Time
	used         map[string]bool
	nonceFetches int
	exchanges    int
	body         map[string]string
	claims       map[string]any
}

func newFakeDevicePlatform(t *testing.T, pub *ecdsa.PublicKey) *fakeDevicePlatform {
	f := &fakeDevicePlatform{t: t, pub: pub, nonces: map[string]time.Time{}, used: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDevicePlatform) serve(w http.ResponseWriter, r *http.Request) {
	cred := deviceCred(f.srv.URL, "")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == agentExchangeNoncePath:
		f.nonceFetches++
		assert.Equal(f.t, cred.TenantID, r.URL.Query().Get("tenant_id"))
		assert.Equal(f.t, cred.AgentID, r.URL.Query().Get("agent_id"))
		if f.nonceStatus != 0 {
			w.WriteHeader(f.nonceStatus)
			return
		}
		if f.nonceBody != "" {
			_, _ = io.WriteString(w, f.nonceBody)
			return
		}
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		n := base64.RawURLEncoding.EncodeToString(buf)
		f.nonces[n] = time.Now().Add(60 * time.Second)
		if f.issueExpired {
			f.nonces[n] = time.Now().Add(-time.Second)
		}
		f.used[n] = f.issueSpent
		_ = json.NewEncoder(w).Encode(map[string]any{"nonce": n, "ttl_seconds": 60})
	case r.Method == http.MethodPost && r.URL.Path == agentExchangePath:
		f.exchanges++
		require.NoError(f.t, json.NewDecoder(r.Body).Decode(&f.body))
		if f.exchangeStatus != 0 {
			w.WriteHeader(f.exchangeStatus)
			return
		}
		if !f.verify(cred) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"agent_credential_rejected","error_description":"not accepted"}`)
			return
		}
		spiffe := "spiffe://td/tenant/" + cred.TenantID + "/agent/" + cred.AgentID
		_ = json.NewEncoder(w).Encode(map[string]string{
			"token": jwtWithSubject(f.t, spiffe), "token_type": "oidc", "spiffe_id": spiffe,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeDevicePlatform) verify(cred AgentCredential) bool {
	if f.body["refresh_credential"] != "" || f.body["nonce"] == "" || f.body["proof"] == "" {
		return false
	}
	parts := strings.Split(f.body["proof"], ".")
	if len(parts) != 3 {
		return false
	}
	rawHeader, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var header map[string]string
	if json.Unmarshal(rawHeader, &header) != nil || len(header) != 2 || header["alg"] != "ES256" || header["typ"] != "dpop+jwt" {
		return false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(f.pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return false
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(payload, &f.claims) != nil {
		return false
	}
	base := f.publicBase
	if base == "" {
		base = f.srv.URL
	}
	iat, _ := f.claims["iat"].(float64)
	age := time.Since(time.Unix(int64(iat), 0))
	if f.claims["nonce"] != f.body["nonce"] || f.claims["htm"] != http.MethodPost ||
		f.claims["htu"] != base+agentExchangePath || f.claims["agent_id"] != cred.AgentID ||
		age > 60*time.Second || age < -5*time.Second {
		return false
	}
	n := f.body["nonce"]
	expiry, issued := f.nonces[n]
	if !issued || f.used[n] || !time.Now().Before(expiry) {
		return false
	}
	f.used[n] = true
	return true
}

func deviceCred(platformURL, thumbprint string) AgentCredential {
	return AgentCredential{
		PlatformURL: platformURL, TenantID: "11111111-1111-1111-1111-111111111111",
		AgentID: "22222222-2222-2222-2222-222222222222", CredentialKind: CredentialKindDeviceKey,
		DeviceKeyThumbprint: thumbprint,
	}
}

// useDeviceKey wires signer as this test's device key and counts closes.
func useDeviceKey(t *testing.T, signer crypto.Signer, openErr error) *int {
	t.Helper()
	closes := 0
	prev := AgentDeviceKeyOpener
	AgentDeviceKeyOpener = func(AgentCredential) (crypto.Signer, func(), error) {
		if openErr != nil {
			return nil, nil, openErr
		}
		return signer, func() { closes++ }, nil
	}
	t.Cleanup(func() { AgentDeviceKeyOpener = prev })
	return &closes
}

type failingSigner struct{ pub crypto.PublicKey }

func (s failingSigner) Public() crypto.PublicKey { return s.pub }
func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the TPM refused to sign")
}

func TestDeviceExchangeSignsAFreshNonceAndPresentsNoBearer(t *testing.T) {
	isolateConfig(t)
	key, thumb := newTestDeviceKey(t)
	closes := useDeviceKey(t, key, nil)
	f := newFakeDevicePlatform(t, &key.PublicKey)

	before := time.Now().Unix()
	got, err := ExchangeAgentCredential(f.srv.URL, deviceCred(f.srv.URL, thumb))
	require.NoError(t, err)
	assert.Equal(t, "spiffe://td/tenant/11111111-1111-1111-1111-111111111111/agent/22222222-2222-2222-2222-222222222222", got.SPIFFEID)

	keys := make([]string, 0, len(f.body))
	for k := range f.body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	assert.Equal(t, []string{"agent_id", "nonce", "proof", "tenant_id"}, keys, "exactly the device shape, never a refresh_credential")
	assert.Equal(t, f.srv.URL+agentExchangePath, f.claims["htu"], "htu is the URL the POST went to")
	assert.GreaterOrEqual(t, int64(f.claims["iat"].(float64)), before)
	assert.Equal(t, 1, *closes, "the key is released after signing")
}

func TestDeviceExchangeRefusesEveryFailure(t *testing.T) {
	cases := []struct {
		name      string
		signer    func(t *testing.T) (crypto.Signer, string)
		openErr   error
		noOpener  bool
		platform  func(f *fakeDevicePlatform)
		rejected  bool // the platform's own verdict, which discards a pending entry
		fetches   int
		exchanges int
	}{
		{name: "reused nonce", platform: func(f *fakeDevicePlatform) { f.issueSpent = true }, rejected: true, fetches: 1, exchanges: 1},
		{name: "stale nonce", platform: func(f *fakeDevicePlatform) { f.issueExpired = true }, rejected: true, fetches: 1, exchanges: 1},
		{name: "htu names another platform", platform: func(f *fakeDevicePlatform) { f.publicBase = "https://platform.example" }, rejected: true, fetches: 1, exchanges: 1},
		{name: "proof by a key the platform does not hold", platform: func(f *fakeDevicePlatform) {
			other, _ := newTestDeviceKey(f.t)
			f.pub = &other.PublicKey
		}, rejected: true, fetches: 1, exchanges: 1},
		{name: "exchange unavailable", platform: func(f *fakeDevicePlatform) { f.exchangeStatus = http.StatusServiceUnavailable }, fetches: 1, exchanges: 1},
		{name: "proxy 401 without the platform verdict", platform: func(f *fakeDevicePlatform) { f.exchangeStatus = http.StatusUnauthorized }, fetches: 1, exchanges: 1},
		{name: "nonce door unavailable", platform: func(f *fakeDevicePlatform) { f.nonceStatus = http.StatusServiceUnavailable }, fetches: 1},
		{name: "nonce that is not base64url", platform: func(f *fakeDevicePlatform) { f.nonceBody = `{"nonce":"a b\u001b[31m"}` }, fetches: 1},
		{name: "empty nonce", platform: func(f *fakeDevicePlatform) { f.nonceBody = `{"nonce":""}` }, fetches: 1},
		{name: "signer error", signer: func(t *testing.T) (crypto.Signer, string) {
			k, thumb := newTestDeviceKey(t)
			return failingSigner{pub: k.Public()}, thumb
		}, fetches: 1},
		{name: "non-ES256 key", signer: func(t *testing.T) (crypto.Signer, string) {
			k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			require.NoError(t, err)
			return k, "any"
		}},
		{name: "a key that is not the enrolled one", signer: func(t *testing.T) (crypto.Signer, string) {
			k, _ := newTestDeviceKey(t)
			_, enrolled := newTestDeviceKey(t)
			return k, enrolled
		}},
		{name: "opener fails", openErr: errors.New("no TPM")},
		{name: "no opener in this build", noOpener: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateConfig(t)
			key, thumb := newTestDeviceKey(t)
			var signer crypto.Signer = key
			if tc.signer != nil {
				signer, thumb = tc.signer(t)
			}
			useDeviceKey(t, signer, tc.openErr)
			if tc.noOpener {
				AgentDeviceKeyOpener = nil
			}
			f := newFakeDevicePlatform(t, &key.PublicKey)
			if tc.platform != nil {
				tc.platform(f)
			}

			_, err := ExchangeAgentCredential(f.srv.URL, deviceCred(f.srv.URL, thumb))
			require.Error(t, err, "every failure refuses; none is permissive")
			assert.Equal(t, tc.rejected, IsAgentCredentialRejected(err))
			assert.Equal(t, tc.fetches, f.nonceFetches, "nonce fetches")
			assert.Equal(t, tc.exchanges, f.exchanges, "exchange posts")
			if tc.noOpener {
				assert.Contains(t, err.Error(), ErrNoAgentDeviceKey.Error())
			}
		})
	}
}

// The proof names the URL the request goes to, not a platform the caller
// asserts: a proof minted for one platform cannot redeem at another.
func TestDeviceExchangeProofNamesTheTargetPlatform(t *testing.T) {
	key, _ := newTestDeviceKey(t)
	proof, err := signAgentExchangeProof(key, "https://a.example"+agentExchangePath, "n", "agent", "", time.Unix(100, 0))
	require.NoError(t, err)
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	assert.Equal(t, map[string]any{
		"nonce": "n", "htm": "POST", "htu": "https://a.example/api/agent/credential-exchange",
		"iat": float64(100), "agent_id": "agent",
	}, claims)
	u, err := url.Parse(claims["htu"].(string))
	require.NoError(t, err)
	assert.Empty(t, u.RawQuery)
}
