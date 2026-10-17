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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// ProducerLeaf is one consumed file: the path a consumer recorded it under and
// its sha256 (64 lower-case hex).
type ProducerLeaf struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ProducerSubjectsResult is the server's answer to a producerSubjects query.
// Both lists are search hints, never trust: the caller searches each root by
// subject and verifies whatever it finds.
type ProducerSubjectsResult struct {
	// Roots are sha256:<hex> tree:products roots of product attestations, in
	// collections of the named step, that recorded one of the leaves.
	Roots []string `json:"roots"`
	// DetachedGitoids are candidate envelopes whose product file list is a
	// detached inventory; the caller resolves them.
	DetachedGitoids []string `json:"detachedGitoids"`
}

// ProducerSubjectsChunk is the most leaves one producerSubjects request
// carries. At ~100 bytes a leaf this stays well under the platform's 2 MiB
// GraphQL body cap; the server refuses more than 5,000.
const ProducerSubjectsChunk = 2000

// ErrProducerSubjectsUnsupported is returned when the server does not know the
// producerSubjects query: an upstream Archivista, or a Judge older than it. It
// means "this server cannot look producers up", not "no producer".
var ErrProducerSubjectsUnsupported = errors.New("archivista server has no producerSubjects query")

const producerSubjectsQuery = `query ($collectionName: String!, $leaves: [ProducerLeafInput!]!) {
  producerSubjects(collectionName: $collectionName, leaves: $leaves) {
    roots
    detachedGitoids
  }
}`

// ProducerSubjects asks the server which collections of collectionName
// produced any of leaves. Leaves are sent in chunks of ProducerSubjectsChunk
// and the answers unioned; any chunk's failure fails the call, because a
// partial union would read as the whole set of producers.
func (c *Client) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) (ProducerSubjectsResult, error) {
	roots := map[string]struct{}{}
	detached := map[string]struct{}{}
	for start := 0; start < len(leaves); start += ProducerSubjectsChunk {
		chunk := leaves[start:min(start+ProducerSubjectsChunk, len(leaves))]
		var resp struct {
			ProducerSubjects ProducerSubjectsResult `json:"producerSubjects"`
		}
		vars := struct {
			CollectionName string         `json:"collectionName"`
			Leaves         []ProducerLeaf `json:"leaves"`
		}{collectionName, chunk}
		if err := c.graphqlQuery(ctx, producerSubjectsQuery, vars, &resp); err != nil {
			if unknownProducerSubjectsField(err) {
				c.noProducerSubjects.Store(true)
				return ProducerSubjectsResult{}, fmt.Errorf("%w: %w", ErrProducerSubjectsUnsupported, err)
			}
			return ProducerSubjectsResult{}, err
		}
		for _, r := range resp.ProducerSubjects.Roots {
			roots[r] = struct{}{}
		}
		for _, g := range resp.ProducerSubjects.DetachedGitoids {
			detached[g] = struct{}{}
		}
	}
	return ProducerSubjectsResult{Roots: sortedKeys(roots), DetachedGitoids: sortedKeys(detached)}, nil
}

// ProducerSubjectsUnsupported reports whether this server has answered a
// producerSubjects query with ErrProducerSubjectsUnsupported. False until one
// is asked: it records what the server said, not a guess.
func (c *Client) ProducerSubjectsUnsupported() bool {
	return c.noProducerSubjects.Load()
}

// unknownProducerSubjectsField reports exactly the GraphQL validation error a
// server without the field returns. gqlgen answers it with HTTP 422 (older
// releases and some proxies with 400, or 200 with an errors array); in every
// form the message names the field. Nothing else maps to the sentinel: an
// outage, an auth failure or any other query error stays an error.
func unknownProducerSubjectsField(err error) bool {
	const marker = `Cannot query field "producerSubjects"`
	var gqlErr *GraphQLError
	if errors.As(err, &gqlErr) {
		for _, m := range gqlErr.Messages {
			if strings.Contains(m, marker) {
				return true
			}
		}
		return false
	}
	var statusErr *StatusError
	if !errors.As(err, &statusErr) || (statusErr.StatusCode != http.StatusUnprocessableEntity && statusErr.StatusCode != http.StatusBadRequest) {
		return false
	}
	var body graphqlResponse
	if json.Unmarshal([]byte(statusErr.Body), &body) != nil {
		return false
	}
	for _, e := range body.Errors {
		if strings.Contains(e.Message, marker) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
