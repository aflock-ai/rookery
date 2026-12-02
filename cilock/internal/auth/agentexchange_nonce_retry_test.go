// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noNonceRetryDelay(t *testing.T) {
	t.Helper()
	// Keep the production schedule's length: only the waits are zeroed, so a
	// change to the number of attempts still shows in these tests.
	previous := agentNonceRetryDelays
	agentNonceRetryDelays = make([]time.Duration, len(previous))
	t.Cleanup(func() { agentNonceRetryDelays = previous })
}

// A pod stopped mid-rollout drops the connection ("unexpected EOF"). The nonce
// GET is idempotent and precedes any exchange, so it is asked again; seen in
// prod 2026-12-02 17:48-17:54Z, when a canary scale-down failed a mint and the
// release board's federation proof with one dropped request each.
func TestAgentExchangeNonceRetriesADroppedConnection(t *testing.T) {
	for name, drop := range map[string]error{
		"unexpected EOF": io.ErrUnexpectedEOF,
		"EOF":            io.EOF,
		"reset":          syscall.ECONNRESET,
	} {
		t.Run(name, func(t *testing.T) {
			noNonceRetryDelay(t)
			calls := 0
			setAgentExchangeTransport(t, func(*http.Request) (*http.Response, error) {
				calls++
				if calls < 3 {
					return nil, drop
				}
				return agentExchangeResponse(http.StatusOK, `{"nonce":"bm9uY2U"}`), nil
			})
			nonce, err := fetchAgentExchangeNonce("https://platform.example.com", AgentCredential{TenantID: "t-1", AgentID: "a-1"})
			require.NoError(t, err)
			assert.Equal(t, "bm9uY2U", nonce)
			assert.Equal(t, 3, calls)
		})
	}
}

// The retry is bounded: three dropped connections are an error, not a hang.
func TestAgentExchangeNonceRetryIsBounded(t *testing.T) {
	noNonceRetryDelay(t)
	calls := 0
	setAgentExchangeTransport(t, func(*http.Request) (*http.Response, error) {
		calls++
		return nil, io.ErrUnexpectedEOF
	})
	_, err := fetchAgentExchangeNonce("https://platform.example.com", AgentCredential{TenantID: "t-1", AgentID: "a-1"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected EOF")
	assert.Equal(t, 3, calls, "production asks three times")
}

// A pod can send 200 and stop partway through the body: the read fails with
// "unexpected EOF" after the headers, and that attempt is asked again too.
func TestAgentExchangeNonceRetriesABodyCutShort(t *testing.T) {
	noNonceRetryDelay(t)
	calls := 0
	setAgentExchangeTransport(t, func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header),
				Body: io.NopCloser(io.MultiReader(strings.NewReader(`{"nonce":"bm9`), iotest.ErrReader(io.ErrUnexpectedEOF)))}, nil
		}
		return agentExchangeResponse(http.StatusOK, `{"nonce":"bm9uY2U"}`), nil
	})
	nonce, err := fetchAgentExchangeNonce("https://platform.example.com", AgentCredential{TenantID: "t-1", AgentID: "a-1"})
	require.NoError(t, err)
	assert.Equal(t, "bm9uY2U", nonce)
	assert.Equal(t, 2, calls)
}

// Only a dropped connection is asked again here: a timeout keeps its own type
// for the exchange's retry loop, and an HTTP answer is the platform's.
func TestAgentExchangeNonceDoesNotRetryTimeoutsOrAnswers(t *testing.T) {
	noNonceRetryDelay(t)
	calls := 0
	setAgentExchangeTransport(t, func(*http.Request) (*http.Response, error) {
		calls++
		return nil, context.DeadlineExceeded
	})
	_, err := fetchAgentExchangeNonce("https://platform.example.com", AgentCredential{TenantID: "t-1", AgentID: "a-1"})
	var timeout *agentExchangeTransportTimeout
	require.ErrorAs(t, err, &timeout)
	assert.Equal(t, 1, calls)

	calls = 0
	setAgentExchangeTransport(t, func(*http.Request) (*http.Response, error) {
		calls++
		return agentExchangeResponse(http.StatusBadGateway, "bad gateway"), nil
	})
	_, err = fetchAgentExchangeNonce("https://platform.example.com", AgentCredential{TenantID: "t-1", AgentID: "a-1"})
	require.Error(t, err)
	assert.Equal(t, 1, calls)
}
