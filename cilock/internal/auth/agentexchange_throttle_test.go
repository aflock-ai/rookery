// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A 429 is reported to the caller as a throttle, with the platform's
// Retry-After in seconds when it sent a usable one (zero otherwise), as a
// typed field; the error is still redacted and is not a rejection of the
// credential.
func TestAgentExchangeThrottleCarriesRetryAfter(t *testing.T) {
	isolateConfig(t)
	for name, tc := range map[string]struct {
		header string
		want   time.Duration
		ok     bool
	}{
		"seconds":      {header: "7", want: 7 * time.Second, ok: true},
		"absent":       {header: "", ok: true},
		"not a number": {header: "soon", ok: true},
		"negative":     {header: "-3", ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			setAgentExchangeTransport(t, func(*http.Request) (*http.Response, error) {
				resp := agentExchangeResponse(http.StatusTooManyRequests, `{"error":"rate_limited","echo":"`+theSecret+`"}`)
				if tc.header != "" {
					resp.Header.Set("Retry-After", tc.header)
				}
				return resp, nil
			})
			_, err := ExchangeAgentCredential("https://platform.example.com", AgentCredential{
				TenantID: "t-1", AgentID: "a-1", RefreshCredential: theSecret,
			})
			require.Error(t, err)
			assert.NotContains(t, err.Error(), theSecret)
			assert.False(t, IsAgentCredentialRejected(err), "a throttle is not a verdict on the credential")
			got, ok := AgentExchangeThrottled(err)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
	_, ok := AgentExchangeThrottled(errors.New("HTTP 429"))
	assert.False(t, ok, "only the exchange's own typed answer is a throttle")
}

// A device-bound principal spends two requests of the one budget per
// exchange; a 429 at either door is the same throttle, and a throttled
// nonce door is not followed by an exchange.
func TestDeviceExchangeThrottleAtEitherDoor(t *testing.T) {
	for name, tc := range map[string]struct {
		edit      func(f *fakeDevicePlatform)
		exchanges int
	}{
		"nonce door":    {edit: func(f *fakeDevicePlatform) { f.nonceStatus = http.StatusTooManyRequests }, exchanges: 0},
		"exchange door": {edit: func(f *fakeDevicePlatform) { f.exchangeStatus = http.StatusTooManyRequests }, exchanges: 1},
	} {
		t.Run(name, func(t *testing.T) {
			isolateConfig(t)
			key, thumb := newTestDeviceKey(t)
			useDeviceKey(t, key, nil)
			f := newFakeDevicePlatform(t, &key.PublicKey)
			tc.edit(f)
			_, err := ExchangeAgentCredential(f.srv.URL, deviceCred(f.srv.URL, thumb))
			require.Error(t, err)
			_, throttled := AgentExchangeThrottled(err)
			assert.True(t, throttled)
			assert.False(t, IsAgentCredentialRejected(err))
			assert.Equal(t, 1, f.nonceFetches)
			assert.Equal(t, tc.exchanges, f.exchanges)
		})
	}
}
