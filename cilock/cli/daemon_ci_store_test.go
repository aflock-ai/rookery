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

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A platform the daemon cannot read as an https origin still serves the CI
// tools, with no runner: ci_run answers ci-no-runner rather than running
// against an unknown platform. The interface holds no typed nil.
func TestDaemonCIToolsWithoutAPlatformHaveNoRunner(t *testing.T) {
	require.True(t, daemonCITools("http://platform.example").Runner == nil, "the Runner interface is nil, not a typed nil")
}

// ciGitoid is the Archivista gitoid (git blob sha256) of b.
func ciGitoid(b []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

type archivistaSeen struct {
	mu      sync.Mutex
	bearers []string
	digests []string
}

// fakeArchivista answers the runner's two reads: the subject search, page i
// of it with pages[i] (a nil page answers 500), and a download of stored
// under its gitoid. It records the bearer of every request and the subject
// digests each search sent.
func fakeArchivista(t *testing.T, pages [][]string, stored []byte) (*ciStore, *archivistaSeen) {
	t.Helper()
	seen := &archivistaSeen{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.mu.Lock()
		defer seen.mu.Unlock()
		seen.bearers = append(seen.bearers, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/archivista/query":
			var q struct {
				Variables struct {
					SubjectDigests []string `json:"subjectDigests"`
					After          string   `json:"after"`
				} `json:"variables"`
			}
			if json.NewDecoder(r.Body).Decode(&q) != nil {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			seen.digests = append(seen.digests, q.Variables.SubjectDigests...)
			page := 0
			if q.Variables.After != "" {
				page, _ = strconv.Atoi(q.Variables.After)
			}
			if page >= len(pages) || pages[page] == nil {
				http.Error(w, "unavailable", http.StatusInternalServerError)
				return
			}
			edges := make([]map[string]any, 0, len(pages[page]))
			for _, g := range pages[page] {
				edges = append(edges, map[string]any{"node": map[string]string{"gitoidSha256": g}})
			}
			info := map[string]any{"hasNextPage": page+1 < len(pages)}
			if page+1 < len(pages) {
				info["endCursor"] = strconv.Itoa(page + 1)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"dsses": map[string]any{
				"edges": edges, "pageInfo": info}}})
		case r.Method == http.MethodGet && stored != nil && r.URL.Path == "/archivista/download/"+ciGitoid(stored):
			_, _ = w.Write(stored)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &ciStore{platform: srv.URL, bearer: func() (string, error) { return "agent-bearer", nil }, http: srv.Client()}, seen
}

// The nonce lookup searches for the digest `cilock run --subjects` gives the
// nonce subject (sha256 of its name), with the agent's bearer, and returns
// every gitoid the platform lists, on every page: the runner offers evidence
// only when the list is exactly its own collection, so a lookup that stopped
// at the first page would miss a second one.
func TestCIStoreListsTheNonceSubjectWithTheAgentBearer(t *testing.T) {
	const nonce = "run-0123456789abcdef0123456789abcdef"
	s, seen := fakeArchivista(t, [][]string{{"g1"}, {"g2"}}, nil)
	got, err := s.collections(context.Background(), nonce)
	require.NoError(t, err)
	require.Equal(t, []string{"g1", "g2"}, got, "the second page is read")
	sum := sha256.Sum256([]byte("cilockd-run:" + nonce))
	require.Equal(t, []string{hex.EncodeToString(sum[:]), hex.EncodeToString(sum[:])}, seen.digests)
	require.Equal(t, []string{"Bearer agent-bearer", "Bearer agent-bearer"}, seen.bearers)

	broken, _ := fakeArchivista(t, [][]string{{"g1"}, nil}, nil)
	_, err = broken.collections(context.Background(), nonce)
	require.Error(t, err, "a page that fails fails the lookup, never a shorter list")

	_, err = s.collections(context.Background(), "")
	require.Error(t, err, "no nonce is no lookup")
	s.bearer = func() (string, error) { return "", errNoAgent }
	_, err = s.collections(context.Background(), nonce)
	require.ErrorIs(t, err, errNoAgent, "no bearer is an error, never an anonymous search")
	require.Len(t, seen.bearers, 2, "neither refusal reached the platform")
}

// The stored check passes only for the exact bytes the platform holds under
// the gitoid: a collection rewritten after upload, or one the platform does
// not hold, is refused.
func TestCIStoreStoredIsTheExactBytes(t *testing.T) {
	good := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`)
	s, seen := fakeArchivista(t, nil, good)
	require.NoError(t, s.stored(context.Background(), ciGitoid(good), good))
	rewritten := append(append([]byte(nil), good...), ' ')
	require.Error(t, s.stored(context.Background(), ciGitoid(good), rewritten), "rewritten after upload")
	other := []byte("not stored")
	require.Error(t, s.stored(context.Background(), ciGitoid(other), other), "not held by the platform")
	for _, b := range seen.bearers {
		require.Equal(t, "Bearer agent-bearer", b)
	}
}
