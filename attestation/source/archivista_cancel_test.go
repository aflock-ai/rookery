// jade:ring local
//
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

package source

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation/archivista"
)

// cancelDuringDownloadServer answers every query with two gitoids. The first
// downloads normally. While armed, the second download cancels the caller's
// context from inside the handler and then blocks until the request dies, so
// the cancellation lands mid-download on every run and on every host. That is
// the case the audit-tagged ContextCancelledDuringDownload test only reached
// on a fast x86 runner (#12837): elsewhere its cancel landed in the query.
func cancelDuringDownloadServer(t *testing.T, cancel *atomic.Pointer[context.CancelFunc]) (*httptest.Server, string, string) {
	t.Helper()
	body1, err := json.Marshal(memoEnvelope(t, "step1", map[string]string{"sha256": "abc"}))
	if err != nil {
		t.Fatal(err)
	}
	// A second, distinct body for the same collection: the client re-hashes
	// each download, so each gitoid must address exactly the bytes served.
	body2 := append(append([]byte{}, body1...), '\n')
	gid1, gid2 := envelopeGitoid(t, body1), envelopeGitoid(t, body2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/query":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"dsses": map[string]any{"edges": []map[string]any{
				{"node": map[string]any{"gitoidSha256": gid1}},
				{"node": map[string]any{"gitoidSha256": gid2}},
			}}}})
		case "/download/" + gid1:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body1)
		case "/download/" + gid2:
			if c := cancel.Load(); c != nil {
				(*c)()
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body2)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, gid1, gid2
}

// A search cancelled mid-download is an error, not an empty answer, and it
// commits nothing: no gitoid enters the seen-set and the search is not
// memoized, so a retry with a live context finds every candidate.
func TestArchivistaSource_CancelledDownloadCommitsNothing(t *testing.T) {
	var cancel atomic.Pointer[context.CancelFunc]
	srv, gid1, gid2 := cancelDuringDownloadServer(t, &cancel)
	src := NewArchivistaSource(archivista.New(srv.URL))

	ctx, c := context.WithCancel(context.Background())
	defer c()
	cancel.Store(&c)

	_, err := src.Search(ctx, "step1", []string{"abc"}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a search cancelled mid-download must return context.Canceled, got %v", err)
	}
	src.mu.Lock()
	seen, memo := len(src.seenCollectionGitoids), len(src.completedSearches)
	src.mu.Unlock()
	if seen != 0 || memo != 0 {
		t.Fatalf("a cancelled search committed state: %d seen gitoids, %d memoized searches", seen, memo)
	}

	cancel.Store(nil)
	retry, err := src.Search(context.Background(), "step1", []string{"abc"}, nil)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(retry) != 2 || retry[0].Reference != gid1 || retry[1].Reference != gid2 {
		t.Fatalf("the retry must find both candidates, got %+v", retry)
	}
}

// The predicate-type search has its own seen-set and the same obligation.
func TestArchivistaSource_SearchByPredicateType_CancelledDownloadCommitsNothing(t *testing.T) {
	var cancel atomic.Pointer[context.CancelFunc]
	srv, gid1, gid2 := cancelDuringDownloadServer(t, &cancel)
	src := NewArchivistaSource(archivista.New(srv.URL))

	ctx, c := context.WithCancel(context.Background())
	defer c()
	cancel.Store(&c)

	_, err := src.SearchByPredicateType(ctx, []string{collectionPredicateType}, []string{"abc"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a predicate search cancelled mid-download must return context.Canceled, got %v", err)
	}
	src.mu.Lock()
	seen := len(src.seenPredicateGitoids)
	src.mu.Unlock()
	if seen != 0 {
		t.Fatalf("a cancelled predicate search marked %d gitoids seen", seen)
	}

	cancel.Store(nil)
	retry, err := src.SearchByPredicateType(context.Background(), []string{collectionPredicateType}, []string{"abc"})
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(retry) != 2 || retry[0].Reference != gid1 || retry[1].Reference != gid2 {
		t.Fatalf("the retry must find both candidates, got %+v", retry)
	}
}
