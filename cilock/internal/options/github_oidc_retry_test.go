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

package options

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// oidcEndpoint serves the given statuses in order, then 200 with a token. It
// returns the request counter and the slept durations (sleep is faked).
func oidcEndpoint(t *testing.T, statuses []int, retryAfter string) (*atomic.Int32, *[]time.Duration) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(hits.Add(1)) - 1
		if n < len(statuses) {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			http.Error(w, "upstream request timeout", statuses[n])
			return
		}
		_, _ = w.Write([]byte(`{"value":"tok"}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", srv.URL+"/token")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req")
	var slept []time.Duration
	oldSleep, oldPolicy := oidcSleep, oidcRetry
	oidcSleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { oidcSleep, oidcRetry = oldSleep, oldPolicy })
	return &hits, &slept
}

// The 2026-11-13 failure: GitHub answered 504 and a 12-minute traced build
// died at signing. Five transient answers in a row must still yield a token.
func TestOIDCTokenRequestRetriesTransient5xx(t *testing.T) {
	hits, slept := oidcEndpoint(t, []int{504, 504, 504, 502, 503}, "")
	tok, err := fetchGitHubOIDCToken("aud")
	require.NoError(t, err)
	require.Equal(t, "tok", tok)
	require.EqualValues(t, 6, hits.Load())
	require.Len(t, *slept, 5)
	for _, d := range *slept {
		require.LessOrEqual(t, d, oidcRetry.MaxDelay)
		require.Positive(t, d)
	}
}

func TestOIDCTokenRequestDoesNotRetryAForbiddenCredential(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusUnauthorized, http.StatusBadRequest} {
		hits, slept := oidcEndpoint(t, []int{code, code, code}, "")
		_, err := fetchGitHubOIDCToken("aud")
		require.Error(t, err)
		require.EqualValues(t, 1, hits.Load(), "status %d must not be retried", code)
		require.Empty(t, *slept)
	}
}

func TestOIDCTokenRequestHonoursRetryAfterOn429(t *testing.T) {
	hits, slept := oidcEndpoint(t, []int{429}, "7")
	_, err := fetchGitHubOIDCToken("aud")
	require.NoError(t, err)
	require.EqualValues(t, 2, hits.Load())
	require.Equal(t, []time.Duration{7 * time.Second}, *slept)
}

func TestOIDCTokenRequestGivesUpAfterTheAttemptBudget(t *testing.T) {
	st := make([]int, 50)
	for i := range st {
		st[i] = 504
	}
	hits, slept := oidcEndpoint(t, st, "")
	_, err := fetchGitHubOIDCToken("aud")
	require.ErrorContains(t, err, "OIDC token request returned 504")
	require.EqualValues(t, oidcRetry.Attempts, hits.Load())
	var total time.Duration
	for _, d := range *slept {
		total += d
	}
	require.LessOrEqual(t, total, 3*time.Minute, "total backoff budget")
	require.GreaterOrEqual(t, total, 30*time.Second, "window must outlast a short GitHub blip")
}

func TestOIDCTokenRequestRetriesAConnectionReset(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
			return
		}
		_, _ = w.Write([]byte(`{"value":"tok"}`))
	}))
	defer srv.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", srv.URL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req")
	oldSleep := oidcSleep
	oidcSleep = func(time.Duration) {}
	defer func() { oidcSleep = oldSleep }()
	tok, err := fetchGitHubOIDCToken("aud")
	require.NoError(t, err)
	require.Equal(t, "tok", tok)
}
