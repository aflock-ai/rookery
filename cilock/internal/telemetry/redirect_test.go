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

package telemetry

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// The session bearer an event carries never follows a redirect to another
// origin. net/http compares names without ports, so a 307 to the same name on
// another port would otherwise resend the bearer and the event there.
func TestTheEventBearerNeverFollowsARedirectOffItsOrigin(t *testing.T) {
	var mu sync.Mutex
	var reached []string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached = append(reached, r.Header.Get("Authorization"))
		mu.Unlock()
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	prev := endpoint
	endpoint = srv.URL + "/cli/t"
	t.Cleanup(func() { endpoint = prev })

	postEvent("session-bearer", "acct", "user", "run", "v0", "ok")

	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, reached, "the session bearer reached another origin")
}
