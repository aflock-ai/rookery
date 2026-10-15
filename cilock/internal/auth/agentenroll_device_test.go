// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	devTestDeviceCode = "dc-0123456789abcdef-never-printed"
	devTestUserCode   = "ABCD-EFGH"
	devTestSecret     = "agent-refresh-credential-from-the-platform"
	devTestTenant     = "11111111-1111-1111-1111-111111111111"
)

// fakeEnrollPlatform plays /oauth/device/code and /oauth/device/token. Each
// poll takes the next scripted answer; "deliver" seals devTestSecret to the
// seal_pub cilock sent, under the state it sent, the way the browser does.
type fakeEnrollPlatform struct {
	t        *testing.T
	mu       sync.Mutex
	approval agentEnrollApproval
	codeReq  map[string]any
	polls    []string
	answers  []func(w http.ResponseWriter)
	// mutate edits a delivery before it is written, for the refusal cases.
	mutate func(*agentEnrollDelivery)
	url    string
}

func (f *fakeEnrollPlatform) deliver(w http.ResponseWriter) {
	eph, sealed := sealForTest(f.t, f.approval.SealPub, devTestSecret, f.approval.State)
	d := agentEnrollDelivery{
		TokenType: agentEnrollTokenType, TenantID: devTestTenant, TenantName: "Acme",
		AgentID: "22222222-2222-2222-2222-222222222222", DisplayName: f.approval.Name,
		ExpiresAt:    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		EphemeralPub: eph, SealedCredential: sealed, Email: "human@example.com",
	}
	if f.mutate != nil {
		f.mutate(&d)
	}
	_ = json.NewEncoder(w).Encode(d)
}

func oauthAnswer(code string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
}

func (f *fakeEnrollPlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case deviceCodePath:
		require.NoError(f.t, json.Unmarshal(body, &f.codeReq))
		raw, _ := json.Marshal(f.codeReq["approval"])
		require.NoError(f.t, json.Unmarshal(raw, &f.approval))
		_ = json.NewEncoder(w).Encode(deviceCodeResponse{
			DeviceCode: devTestDeviceCode, UserCode: devTestUserCode,
			VerificationURI: "https://platform.example/auth/agent-enroll", VerificationURIComplete: "https://platform.example/auth/agent-enroll?user_code=" + devTestUserCode,
			ExpiresIn: 600, Interval: 1,
		})
	case deviceTokenPath:
		f.polls = append(f.polls, string(body))
		if len(f.answers) == 0 {
			oauthAnswer("authorization_pending")(w)
			return
		}
		next := f.answers[0]
		f.answers = f.answers[1:]
		next(w)
	default:
		http.NotFound(w, r)
	}
}

func runDeviceEnroll(t *testing.T, f *fakeEnrollPlatform, params EnrollParams) (*DeviceEnrollResult, []string, error) {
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
	res, err := DeviceEnroll(ctx, srv.URL, params, func(uc, uri, complete string) {
		printed = append(printed, uc, uri, complete)
	})
	return res, printed, err
}

func TestDeviceEnrollPollsStoresPendingAndNeverPrintsTheSecrets(t *testing.T) {
	f := &fakeEnrollPlatform{answers: []func(http.ResponseWriter){oauthAnswer("authorization_pending"), nil}}
	f.answers[1] = f.deliver

	// Anything DeviceEnroll writes to stdout itself is captured too.
	r, w, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = w
	res, printed, enrollErr := runDeviceEnroll(t, f, EnrollParams{Repo: "o/r", TTL: 2 * time.Hour})
	os.Stdout = stdout
	require.NoError(t, w.Close())
	out, _ := io.ReadAll(r)
	require.NoError(t, enrollErr)

	assert.Equal(t, agentEnrollClientID, f.codeReq["client_id"])
	assert.Equal(t, agentEnrollScope, f.codeReq["scope"])
	assert.Equal(t, agentEnrollKind, f.approval.Kind)
	assert.Equal(t, int64(7200), f.approval.TTLSeconds)
	assert.Equal(t, "o/r", f.approval.Repo)
	assert.True(t, strings.HasPrefix(f.approval.Name, "cilock agent on "), "the default label names the host")
	assert.Len(t, f.polls, 2, "a pending answer is not an outcome; the next poll delivers")
	for _, p := range f.polls {
		assert.Contains(t, p, `"client_id":"`+agentEnrollClientID+`"`)
	}

	everything := strings.Join(printed, "\n") + string(out)
	assert.Contains(t, everything, devTestUserCode)
	for _, secret := range []string{devTestDeviceCode, f.approval.State, devTestSecret} {
		assert.NotContains(t, everything, secret, "only the user code and the URIs print")
	}

	assert.Equal(t, "Acme", res.TenantName)
	assert.Equal(t, "human@example.com", res.ApproverEmail)
	assert.Empty(t, res.Cred.RefreshCredential, "the secret does not leave DeviceEnroll")
	pending, err := LookupPendingAgent(res.Cred.PlatformURL)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, devTestSecret, pending.RefreshCredential, "stored PENDING, never active, until redemption")
	active, err := LookupAgent(res.Cred.PlatformURL)
	require.NoError(t, err)
	assert.Nil(t, active)
}

func TestDeviceEnrollSlowDownWidensTheIntervalByFiveForEveryLaterPoll(t *testing.T) {
	var at []time.Time
	f := &fakeEnrollPlatform{}
	stamp := func(next func(http.ResponseWriter)) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { at = append(at, time.Now()); next(w) }
	}
	f.answers = []func(http.ResponseWriter){stamp(oauthAnswer("slow_down")), stamp(oauthAnswer("authorization_pending")), stamp(f.deliver)}
	_, _, err := runDeviceEnroll(t, f, EnrollParams{})
	require.NoError(t, err)
	require.Len(t, at, 3)
	// interval 1 unit, then 6 units after slow_down, and it stays 6.
	assert.GreaterOrEqual(t, at[1].Sub(at[0]), 6*time.Millisecond)
	assert.GreaterOrEqual(t, at[2].Sub(at[1]), 6*time.Millisecond)
}

func TestDeviceEnrollRefusals(t *testing.T) {
	cases := []struct {
		name   string
		answer func(f *fakeEnrollPlatform) func(http.ResponseWriter)
		params EnrollParams
		want   string
		denied bool
	}{
		{name: "denied", answer: func(*fakeEnrollPlatform) func(http.ResponseWriter) { return oauthAnswer("access_denied") }, denied: true},
		{name: "expired", answer: func(*fakeEnrollPlatform) func(http.ResponseWriter) { return oauthAnswer("expired_token") }, want: "expired_token"},
		{name: "redeemed or replayed device code", answer: func(*fakeEnrollPlatform) func(http.ResponseWriter) { return oauthAnswer("invalid_grant") }, want: "invalid_grant"},
		{name: "not an enrollment token", answer: func(f *fakeEnrollPlatform) func(http.ResponseWriter) {
			f.mutate = func(d *agentEnrollDelivery) { d.TokenType = "Bearer" }
			return f.deliver
		}, want: "not an agent enrollment"},
		{name: "no identity", answer: func(f *fakeEnrollPlatform) func(http.ResponseWriter) {
			f.mutate = func(d *agentEnrollDelivery) { d.AgentID = "" }
			return f.deliver
		}, want: "names no tenant or agent"},
		{name: "approved into another tenant than --tenant", params: EnrollParams{Tenant: "33333333-3333-3333-3333-333333333333"}, answer: func(f *fakeEnrollPlatform) func(http.ResponseWriter) {
			return f.deliver
		}, want: "not the --tenant"},
		{name: "sealed under another ceremony's state", answer: func(f *fakeEnrollPlatform) func(http.ResponseWriter) {
			f.mutate = func(d *agentEnrollDelivery) {
				d.EphemeralPub, d.SealedCredential = sealForTest(f.t, f.approval.SealPub, devTestSecret, "another-ceremony")
			}
			return f.deliver
		}, want: "could not be opened"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeEnrollPlatform{}
			f.answers = []func(http.ResponseWriter){tc.answer(f)}
			res, _, err := runDeviceEnroll(t, f, tc.params)
			require.Error(t, err)
			assert.Nil(t, res)
			if tc.denied {
				assert.True(t, errors.Is(err, ErrApprovalDenied))
			} else {
				assert.Contains(t, err.Error(), tc.want)
			}
			pending, lookErr := LookupPendingAgent(f.url)
			require.NoError(t, lookErr)
			assert.Nil(t, pending, "a refused delivery stores nothing")
		})
	}
}

func TestDeviceEnrollBindsTheTenantInTheRequest(t *testing.T) {
	f := &fakeEnrollPlatform{}
	f.answers = []func(http.ResponseWriter){f.deliver}
	_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant})
	require.NoError(t, err)
	assert.Equal(t, devTestTenant, f.approval.TenantID, "the platform enforces the bound tenant too")
}

func TestDeviceEnrollRefusesCleartextPlatform(t *testing.T) {
	isolateConfig(t)
	_, err := DeviceEnroll(context.Background(), "http://platform.example.com", EnrollParams{}, func(string, string, string) {})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "https")
}
