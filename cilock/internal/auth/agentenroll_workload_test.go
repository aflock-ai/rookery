// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A workload principal from a pod (judge docs/design/planned/agent-workload-identity.md
// §2.4, §2.5): the projected ServiceAccount token goes out on cilock's own
// device-code request, the platform delivers a workload principal with nothing
// to open, and every exchange re-reads the token file the kubelet rotates.
// The store holds the file's path, never a token.

const wlTestToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6dmhjbGltYjp2aGNsaW1iLWFnZW50In0.c2ln"

func writeWorkloadToken(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte(token+"\n"), 0o600))
	return path
}

func (f *fakeEnrollPlatform) deliverWorkload(w http.ResponseWriter) {
	d := agentEnrollDelivery{
		TokenType: agentEnrollTokenType, TenantID: devTestTenant, TenantName: "Acme",
		AgentID: "22222222-2222-2222-2222-222222222222", DisplayName: f.approval.Name,
		ExpiresAt: time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), Email: "human@example.com",
		CredentialKind: CredentialKindWorkload,
	}
	if f.mutate != nil {
		f.mutate(&d)
	}
	_ = json.NewEncoder(w).Encode(d)
}

func TestDeviceEnrollSendsTheWorkloadTokenAndStoresOnlyItsPath(t *testing.T) {
	path := writeWorkloadToken(t, wlTestToken)
	f := &fakeEnrollPlatform{}
	f.answers = []func(http.ResponseWriter){func(w http.ResponseWriter) { f.deliverWorkload(w) }}
	res, printed, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, WorkloadTokenFile: path})
	require.NoError(t, err)

	approval := f.codeReq["approval"].(map[string]any)
	assert.Equal(t, map[string]any{"token": wlTestToken}, approval["workload"], "the token travels on cilock's own request, trimmed")
	assert.Equal(t, devTestTenant, approval["tenant_id"])
	assert.Equal(t, float64(90*24*3600), approval["ttl_seconds"], "the long-lived default lifetime")
	assert.NotContains(t, approval, "device_key")
	for _, p := range printed {
		assert.NotContains(t, p, wlTestToken, "the token is never printed")
	}

	pending, err := LookupPendingAgent(res.Cred.PlatformURL)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, CredentialKindWorkload, pending.CredentialKind)
	assert.Equal(t, path, pending.WorkloadTokenFile)
	assert.Empty(t, pending.RefreshCredential)
	raw, err := os.ReadFile(agentStorePathForTest(t))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), wlTestToken, "the store never holds the token")
}

func TestDeviceEnrollWorkloadRefusals(t *testing.T) {
	t.Run("no tenant", func(t *testing.T) {
		f := &fakeEnrollPlatform{}
		_, _, err := runDeviceEnroll(t, f, EnrollParams{WorkloadTokenFile: writeWorkloadToken(t, wlTestToken)})
		require.Error(t, err)
		assert.Nil(t, f.codeReq, "refused before the platform is asked")
	})
	t.Run("a device key too", func(t *testing.T) {
		key, _ := newTestDeviceKey(t)
		f := &fakeEnrollPlatform{}
		_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, WorkloadTokenFile: writeWorkloadToken(t, wlTestToken),
			DeviceKey: &DeviceKey{Signer: key, Custody: "tpm"}})
		require.Error(t, err)
		assert.Nil(t, f.codeReq)
	})
	t.Run("a relative path", func(t *testing.T) {
		f := &fakeEnrollPlatform{}
		_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, WorkloadTokenFile: "token"})
		require.Error(t, err)
		assert.Nil(t, f.codeReq)
	})
	t.Run("an empty token file", func(t *testing.T) {
		f := &fakeEnrollPlatform{}
		_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, WorkloadTokenFile: writeWorkloadToken(t, "")})
		require.Error(t, err)
		assert.Nil(t, f.codeReq)
	})
	for name, mutate := range map[string]func(*agentEnrollDelivery){
		"a bearer principal":          func(d *agentEnrollDelivery) { d.CredentialKind = "bearer" },
		"no kind at all":              func(d *agentEnrollDelivery) { d.CredentialKind = "" },
		"a device-bound principal":    func(d *agentEnrollDelivery) { d.CredentialKind, d.DeviceKeyThumbprint = CredentialKindDeviceKey, "t" },
		"a sealed credential with it": func(d *agentEnrollDelivery) { d.SealedCredential, d.EphemeralPub = "c2VhbGVk", "ZXBo" },
		"a thumbprint with it":        func(d *agentEnrollDelivery) { d.DeviceKeyThumbprint = "t" },
	} {
		t.Run("delivered "+name, func(t *testing.T) {
			f := &fakeEnrollPlatform{mutate: mutate}
			f.answers = []func(http.ResponseWriter){func(w http.ResponseWriter) { f.deliverWorkload(w) }}
			_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, WorkloadTokenFile: writeWorkloadToken(t, wlTestToken)})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "nothing was stored")
			pending, lerr := LookupPendingAgent(f.url)
			require.NoError(t, lerr)
			assert.Nil(t, pending)
		})
	}
	t.Run("a bearer ceremony refuses a workload delivery", func(t *testing.T) {
		f := &fakeEnrollPlatform{}
		f.answers = []func(http.ResponseWriter){func(w http.ResponseWriter) { f.deliverWorkload(w) }}
		_, _, err := runDeviceEnroll(t, f, EnrollParams{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing was stored")
	})
}

// The exchange re-reads the file each time and presents workload_token, and
// nothing else: one shape per request.
func TestWorkloadExchangeRereadsTheTokenFile(t *testing.T) {
	isolateConfig(t)
	path := writeWorkloadToken(t, "first-token")
	var bodies []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"not accepted"}`))
	}))
	t.Cleanup(srv.Close)
	cred := AgentCredential{PlatformURL: srv.URL, TenantID: devTestTenant, AgentID: "a", CredentialKind: CredentialKindWorkload, WorkloadTokenFile: path}
	_, _ = postAgentExchange(srv.URL, cred)
	require.NoError(t, os.WriteFile(path, []byte("second-token"), 0o600))
	_, _ = postAgentExchange(srv.URL, cred)
	require.Len(t, bodies, 2)
	assert.Equal(t, map[string]string{"tenant_id": devTestTenant, "agent_id": "a", "workload_token": "first-token"}, bodies[0])
	assert.Equal(t, "second-token", bodies[1]["workload_token"], "the kubelet rotates the file; every exchange reads it again")
}

func TestWorkloadExchangeWithoutATokenRefusesWithoutARoundTrip(t *testing.T) {
	isolateConfig(t)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	t.Cleanup(srv.Close)
	for name, path := range map[string]string{
		"missing":  filepath.Join(t.TempDir(), "absent"),
		"empty":    writeWorkloadToken(t, ""),
		"oversize": writeWorkloadToken(t, strings.Repeat("a", workloadTokenMaxBytes+1)),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := postAgentExchange(srv.URL, AgentCredential{PlatformURL: srv.URL, TenantID: devTestTenant, AgentID: "a",
				CredentialKind: CredentialKindWorkload, WorkloadTokenFile: path})
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "aaaa")
		})
	}
	assert.Zero(t, calls)
}

// The stored shape: a path and nothing secret; any other mix is not a row.
func TestNormalizeStoredWorkloadAgent(t *testing.T) {
	base := AgentCredential{PlatformURL: "https://platform.example", TenantID: devTestTenant, AgentID: "a", CredentialKind: CredentialKindWorkload}
	ok := base
	// Absolute on the host running the test: "/var/run/..." is relative on
	// Windows (no volume), where the nightly ring runs this package.
	ok.WorkloadTokenFile = filepath.Join(t.TempDir(), "token")
	_, err := normalizeStoredAgent(ok)
	require.NoError(t, err)
	for name, mutate := range map[string]func(c *AgentCredential){
		"no path":              func(c *AgentCredential) { c.WorkloadTokenFile = "" },
		"a relative path":      func(c *AgentCredential) { c.WorkloadTokenFile = "token" },
		"a refresh credential": func(c *AgentCredential) { c.RefreshCredential = "x" },
		"a thumbprint":         func(c *AgentCredential) { c.DeviceKeyThumbprint = "t" },
	} {
		c := ok
		mutate(&c)
		_, err := normalizeStoredAgent(c)
		assert.Error(t, err, name)
	}
	bearer := AgentCredential{PlatformURL: "https://platform.example", TenantID: devTestTenant, AgentID: "a", RefreshCredential: "x", WorkloadTokenFile: "/t"}
	_, err = normalizeStoredAgent(bearer)
	assert.Error(t, err, "only a workload entry names a token file")
}

func agentStorePathForTest(t *testing.T) string {
	t.Helper()
	p, err := AgentStorePath()
	require.NoError(t, err)
	return p
}
