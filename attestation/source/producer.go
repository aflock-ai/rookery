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
	"crypto"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// ProducerLeaf is one file a consumer step recorded as a material: the path it
// recorded and the file's sha256 (lower-case hex).
type ProducerLeaf struct {
	Path   string
	SHA256 string
}

// ProducerSubjectFinder is implemented by a source that can name the collections
// of one step that PRODUCED given files. It answers with the sha256 subject
// digests (as sha256:<hex> seeds) of the producing attestation in each such
// collection, which for a v0.3 product attestor is its tree:products root.
//
// The answer is a search hint and grants no trust: the policy engine searches
// those seeds through Search, so every collection they reach is signature,
// functionary, gate and artifactsFrom checked exactly like a caller-seeded one
// (docs/design/verify-by-artifact-chain.md). A source without this interface
// reaches no chained seeds. An error means the source could not answer; it is
// never a stand-in for "no producer".
type ProducerSubjectFinder interface {
	ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error)
}

// ProducerSubjects implements ProducerSubjectFinder over the loaded envelopes.
// A collection counts only when its inline leaves rebuild to their signed roots,
// so a leaf list that does not match its own commitment answers nothing.
func (s *MemorySource) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error) {
	if len(leaves) == 0 {
		return nil, nil
	}
	want := producerLeafSet(leaves)

	s.mu.RLock()
	defer s.mu.RUnlock()

	seen := map[string]struct{}{}
	for _, ref := range s.referencesByCollectionName[collectionName] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		env, ok := s.envelopesByReference[ref]
		if !ok {
			continue
		}
		for _, seed := range producingSubjects(&env.Collection, want) {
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

// ProducerSubjects forwards to the wrapped source. A wrapped source without the
// capability answers nothing, which leaves verification seed-only.
func (s *VerifiedSource) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error) {
	f, ok := s.source.(ProducerSubjectFinder)
	if !ok {
		return nil, nil
	}
	return f.ProducerSubjects(ctx, collectionName, leaves)
}

// ProducerSubjects answers with the union over every member that can name
// producers. One member's error fails the whole answer: a partial union would
// read as "those are all the producers".
func (s *MultiSource) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error) {
	seen := map[string]struct{}{}
	for _, member := range s.sources {
		f, ok := member.(ProducerSubjectFinder)
		if !ok {
			continue
		}
		seeds, err := f.ProducerSubjects(ctx, collectionName, leaves)
		if err != nil {
			return nil, err
		}
		for _, seed := range seeds {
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

// CanFindProducers reports whether src can answer ProducerSubjects, looking
// through a VerifiedSource to the source it wraps.
func CanFindProducers(src any) bool {
	if v, ok := src.(*VerifiedSource); ok {
		src = v.source
	}
	_, ok := src.(ProducerSubjectFinder)
	return ok
}

func producerLeafSet(leaves []ProducerLeaf) map[string]struct{} {
	want := make(map[string]struct{}, len(leaves))
	for _, l := range leaves {
		want[l.Path+"\x00"+strings.ToLower(l.SHA256)] = struct{}{}
	}
	return want
}

// producingSubjects returns the sha256 subject seeds of every attestation in c
// that produced one of the wanted leaves. The collection's inline leaves must
// rebuild to their signed roots first.
func producingSubjects(c *attestation.Collection, want map[string]struct{}) []string {
	if c.VerifyInlineLeaves() != nil {
		return nil
	}
	var out []string
	for _, att := range c.Attestations {
		producer, ok := att.Attestation.(attestation.Producer)
		if !ok || !producedAny(producer, want) {
			continue
		}
		subjecter, ok := att.Attestation.(attestation.Subjecter)
		if !ok {
			continue
		}
		for _, ds := range subjecter.Subjects() {
			if v, ok := ds[cryptoutil.DigestValue{Hash: crypto.SHA256}]; ok && v != "" {
				out = append(out, cryptoutil.SubjectDigestKey("sha256", strings.ToLower(v)))
			}
		}
	}
	return out
}

func producedAny(p attestation.Producer, want map[string]struct{}) bool {
	for path, product := range p.Products() {
		v, ok := product.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}]
		if !ok {
			continue
		}
		if _, hit := want[path+"\x00"+strings.ToLower(v)]; hit {
			return true
		}
	}
	return false
}
