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

package github_review

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// The GitHub token never follows a redirect off the API's origin. net/http
// compares names without ports or schemes, so a 307 to the same name on
// another port, or to any subdomain, would otherwise carry the token there.
func TestTheGitHubTokenNeverFollowsARedirectOffItsOrigin(t *testing.T) {
	var mu sync.Mutex
	var reached []string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached = append(reached, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer evil.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if r.URL.Path == "/same" {
			http.Redirect(w, r, "/moved", http.StatusMovedPermanently)
			return
		}
		http.Redirect(w, r, evil.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	defer api.Close()
	c := newGHClient(api.URL, "gh-token")

	_, _, err := c.get(context.Background(), "/repos/o/r/pulls/1")
	mu.Lock()
	require.Empty(t, reached, "the GitHub token reached another origin")
	mu.Unlock()
	require.Error(t, err)

	_, _, err = c.get(context.Background(), "/same")
	require.NoError(t, err, "a redirect on the API's own origin is still followed, as GitHub's renames need")
}

// Every target off the first request's origin is refused, including one an
// earlier same-origin hop (an open redirect) pointed at.
func TestSameOriginRedirect(t *testing.T) {
	req := func(u string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, u, nil)
		require.NoError(t, err)
		return r
	}
	first := req("https://api.github.com/repos/o/r")
	for target, ok := range map[string]bool{
		"https://api.github.com/repositories/1":     true,
		"https://API.github.com/repositories/1":     true,
		"https://evil.example/steal":                false,
		"https://evil.api.github.com/steal":         false,
		"https://api.github.com:8443/steal":         false,
		"http://api.github.com/steal":               false,
		"https://api.github.com@evil.example/steal": false,
		"https://user:pw@api.github.com/steal":      false,
		"https://169.254.169.254/latest/meta-data/": false,
	} {
		err := sameOriginRedirect(req(target), []*http.Request{first})
		require.Equal(t, ok, err == nil, "%s: %v", target, err)
	}
	// An open redirect: the second hop is judged against the first request.
	hop := req("https://api.github.com/login?next=https://evil.example/")
	require.Error(t, sameOriginRedirect(req("https://evil.example/"), []*http.Request{first, hop}))
	ten := make([]*http.Request, 10)
	for i := range ten {
		ten[i] = first
	}
	require.Error(t, sameOriginRedirect(req("https://api.github.com/x"), ten), "the hop cap holds")
}
