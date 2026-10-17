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

package archivista

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type producerRequest struct {
	Query     string `json:"query"`
	Variables struct {
		CollectionName string         `json:"collectionName"`
		Leaves         []ProducerLeaf `json:"leaves"`
	} `json:"variables"`
}

func producerServer(t *testing.T, handle func(n int64, req producerRequest, w http.ResponseWriter)) (*Client, *atomic.Int64) {
	t.Helper()
	calls := &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req producerRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		handle(calls.Add(1), req, w)
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL), calls
}

func leavesN(n int) []ProducerLeaf {
	out := make([]ProducerLeaf, n)
	for i := range out {
		out[i] = ProducerLeaf{Path: fmt.Sprintf("f%05d", i), SHA256: fmt.Sprintf("%064x", i)}
	}
	return out
}

func TestProducerSubjects_ChunksAndUnions(t *testing.T) {
	client, calls := producerServer(t, func(n int64, req producerRequest, w http.ResponseWriter) {
		assert.Equal(t, "build", req.Variables.CollectionName)
		assert.LessOrEqual(t, len(req.Variables.Leaves), ProducerSubjectsChunk)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"producerSubjects": map[string]any{
			// Every chunk names the shared root; each names its own too.
			"roots":           []string{"sha256:shared", fmt.Sprintf("sha256:chunk%d", n)},
			"detachedGitoids": []string{fmt.Sprintf("g%d", n)},
		}}})
	})
	got, err := client.ProducerSubjects(t.Context(), "build", leavesN(4500))
	require.NoError(t, err)
	assert.Equal(t, int64(3), calls.Load(), "4,500 leaves go in three requests")
	assert.Equal(t, []string{"sha256:chunk1", "sha256:chunk2", "sha256:chunk3", "sha256:shared"}, got.Roots)
	assert.Equal(t, []string{"g1", "g2", "g3"}, got.DetachedGitoids)
}

func TestProducerSubjects_OneFailedChunkFailsTheCall(t *testing.T) {
	client, _ := producerServer(t, func(n int64, _ producerRequest, w http.ResponseWriter) {
		if n == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"producerSubjects": map[string]any{"roots": []string{"sha256:a"}, "detachedGitoids": []string{}}}})
	})
	got, err := client.ProducerSubjects(t.Context(), "build", leavesN(4500))
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrProducerSubjectsUnsupported), "an outage is not an old server")
	assert.Empty(t, got.Roots, "a partial union is never returned")
}

func TestProducerSubjects_UnknownFieldIsTheSentinelAndNothingElseIs(t *testing.T) {
	unknown := `Cannot query field "producerSubjects" on type "Query".`
	for name, tc := range map[string]struct {
		status  int
		message string
		want    bool
	}{
		"422 unknown field":           {http.StatusUnprocessableEntity, unknown, true},
		"400 unknown field":           {http.StatusBadRequest, unknown, true},
		"200 errors unknown field":    {http.StatusOK, unknown, true},
		"422 other validation error":  {http.StatusUnprocessableEntity, `Cannot query field "dsses" on type "Query".`, false},
		"200 other error":             {http.StatusOK, "leaves[3].sha256 is not 64 lower-case hex", false},
		"403 body naming the field":   {http.StatusForbidden, unknown, false},
		"500 body naming the field":   {http.StatusInternalServerError, unknown, false},
		"200 permission error":        {http.StatusOK, "permission denied", false},
		"422 unknown field, other op": {http.StatusUnprocessableEntity, `Cannot query field "producerSubjectsV2"`, false},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := producerServer(t, func(_ int64, _ producerRequest, w http.ResponseWriter) {
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"message": tc.message}}})
			})
			_, err := client.ProducerSubjects(t.Context(), "build", leavesN(1))
			require.Error(t, err)
			assert.Equal(t, tc.want, errors.Is(err, ErrProducerSubjectsUnsupported), "%v", err)
		})
	}
}

func TestProducerSubjects_GraphQLErrorTextIsUnchanged(t *testing.T) {
	client, _ := producerServer(t, func(_ int64, _ producerRequest, w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"message": "a"}, {"message": "b"}}})
	})
	_, err := client.ProducerSubjects(t.Context(), "build", leavesN(1))
	require.EqualError(t, err, "graphql errors: a; b")
}
