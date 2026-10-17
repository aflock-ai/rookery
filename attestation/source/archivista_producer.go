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
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/archivista"
)

// ErrProducerLookupUnsupported is returned by a ProducerSubjectFinder whose
// backing server cannot look producers up (an Archivista without the
// producerSubjects query). The policy engine reads it as "this source cannot
// name producers": no chained seeds, and the producer step is reported as
// never looked up by material. Every other error stays an evidence error.
var ErrProducerLookupUnsupported = archivista.ErrProducerSubjectsUnsupported

// ProducerSubjects implements ProducerSubjectFinder over the server's
// producerSubjects query (docs/design/planned/archivista-producer-subjects-query.md).
//
// The server's roots are hints, returned as they are: the engine searches each
// through Search and verifies signature, functionary, gate and the orphan rule
// as for any seed. Candidates whose product list is a detached inventory are
// downloaded and resolved here against their signed reference and root
// (ProducingSubjectsOf). A download that fails is an error, never "no producer".
func (s *ArchivistaSource) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error) {
	if collectionName == "" {
		return nil, nil
	}
	query := make([]archivista.ProducerLeaf, 0, len(leaves))
	kept := make([]ProducerLeaf, 0, len(leaves))
	for _, l := range leaves {
		sha := strings.ToLower(l.SHA256)
		// A leaf the server would refuse cannot match a product leaf either
		// (product digests are 64 hex), so it is dropped rather than letting
		// one odd material fail every producer lookup of the verify.
		if l.Path == "" || !validInventoryDigest(sha) {
			continue
		}
		query = append(query, archivista.ProducerLeaf{Path: l.Path, SHA256: sha})
		kept = append(kept, ProducerLeaf{Path: l.Path, SHA256: sha})
	}
	if len(query) == 0 {
		return nil, nil
	}
	res, err := s.client.ProducerSubjects(ctx, collectionName, query)
	if err != nil {
		if errors.Is(err, archivista.ErrProducerSubjectsUnsupported) {
			return nil, err
		}
		return nil, fmt.Errorf("archivista producer lookup for step %q: %w", collectionName, err)
	}
	seen := make(map[string]struct{}, len(res.Roots))
	for _, r := range res.Roots {
		seen[r] = struct{}{}
	}
	lookup := InventoryLookup(ctx, s)
	for _, gitoid := range res.DetachedGitoids {
		env, err := s.client.Download(ctx, gitoid)
		if err != nil {
			return nil, fmt.Errorf("archivista producer lookup: read candidate %s: %w", gitoid, err)
		}
		for _, seed := range ProducingSubjectsOf(gitoid, env, kept, lookup) {
			seen[seed] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for seed := range seen {
		out = append(out, seed)
	}
	sort.Strings(out)
	return out, nil
}

// ProducerLookupUnsupported reports whether this source's server has answered
// that it has no producerSubjects query. FindsAllProducers reads it, so a
// verify against such a server names the producer step it could not look up.
// It is the client's record, so every fork of the source shares it.
func (s *ArchivistaSource) ProducerLookupUnsupported() bool {
	return s.client.ProducerSubjectsUnsupported()
}

var _ ProducerSubjectFinder = (*ArchivistaSource)(nil)
