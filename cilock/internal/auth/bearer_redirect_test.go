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
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// redirectedToAnotherPort is a server that 307s every request to a second
// server on the same name and another port. net/http resends Authorization
// there, because it compares names without ports; the second server records
// what reached it.
func redirectedToAnotherPort(t *testing.T) (origin string, reached func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"value":"x","token":"x"}`))
	}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(func() { srv.Close(); evil.Close() })
	return srv.URL, func() []string { mu.Lock(); defer mu.Unlock(); return got }
}

// The session bearer and the Actions request token never follow a redirect off
// the origin they were addressed to.
func TestBearersNeverFollowARedirectOffTheirOrigin(t *testing.T) {
	t.Run("sign-token exchange", func(t *testing.T) {
		origin, reached := redirectedToAnotherPort(t)
		_, err := ExchangeSignTokenResult(origin, "session-bearer")
		require.Empty(t, reached(), "the session bearer reached another origin")
		require.Error(t, err)
	})
	t.Run("workflow OIDC token", func(t *testing.T) {
		origin, reached := redirectedToAnotherPort(t)
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", origin+"/token")
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "actions-request-token")
		_, err := fetchWorkflowOIDCToken("aud")
		require.Empty(t, reached(), "the Actions request token reached another origin")
		require.Error(t, err)
	})
}
