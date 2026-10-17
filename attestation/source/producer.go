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
	"errors"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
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
// Each candidate is decoded afresh from its envelope and its detached product
// inventory, when it has one, is resolved through this source and held to the
// signed reference and root (Collection.ResolveInventories). A collection
// counts only when its leaves rebuild to their signed roots, so a leaf list or
// inventory that does not match its own commitment answers nothing.
func (s *MemorySource) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error) {
	if len(leaves) == 0 {
		return nil, nil
	}
	// Snapshot under the lock: the inventory lookup below searches this same
	// source and takes the lock itself.
	s.mu.RLock()
	candidates := make([]CollectionEnvelope, 0, len(s.referencesByCollectionName[collectionName]))
	for _, ref := range s.referencesByCollectionName[collectionName] {
		if env, ok := s.envelopesByReference[ref]; ok {
			candidates = append(candidates, env)
		}
	}
	s.mu.RUnlock()

	lookup := InventoryLookup(ctx, s)
	seen := map[string]struct{}{}
	for _, env := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, seed := range ProducingSubjectsOf(env.Reference, env.Envelope, leaves, lookup) {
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

// ProducingSubjectsOf decodes one collection envelope afresh, resolves its
// detached inventories through lookup (each held to the signed reference and
// tree root), and returns the sha256 subject seeds of whatever in it produced
// one of the leaves. Anything that does not decode, resolve or rebuild answers
// nothing: the result is a search hint, so a miss can only cause a false FAIL.
func ProducingSubjectsOf(reference string, env dsse.Envelope, leaves []ProducerLeaf, lookup func(string) ([]byte, bool)) []string {
	ce, err := EnvelopeToCollectionEnvelope(reference, env)
	if err != nil {
		return nil
	}
	if err := ce.Collection.ResolveInventories(lookup, ""); err != nil {
		return nil
	}
	return producingSubjects(&ce, producerLeafSet(leaves))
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
// read as "those are all the producers". The one exception is a member whose
// server cannot look producers up (ErrProducerLookupUnsupported): whatever
// seeds it named alongside the sentinel (a nested MultiSource's capable
// members) are kept, and the union comes back WITH that sentinel, so the
// caller still learns the answer is not the whole set.
func (s *MultiSource) ProducerSubjects(ctx context.Context, collectionName string, leaves []ProducerLeaf) ([]string, error) {
	seen := map[string]struct{}{}
	var unsupported error
	for _, member := range s.sources {
		f, ok := member.(ProducerSubjectFinder)
		if !ok {
			continue
		}
		seeds, err := f.ProducerSubjects(ctx, collectionName, leaves)
		if errors.Is(err, ErrProducerLookupUnsupported) {
			// A nested MultiSource returns the seeds its capable members named
			// together with the sentinel; they are kept, not dropped with it.
			unsupported = err
		} else if err != nil {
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
	return out, unsupported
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

// FindsAllProducers reports whether every source src searches can answer
// ProducerSubjects. CanFindProducers is true for any MultiSource, because the
// MultiSource answers for its capable members and skips the rest; online
// cilock verify is MultiSource(MemorySource, ArchivistaSource), so a member
// that cannot look producers up went unnoticed (#13343). This looks through
// VerifiedSource and into every MultiSource member. A finder whose server has
// answered that it cannot look producers up (ArchivistaSource against an
// upstream Archivista or an older Judge) does not count.
func FindsAllProducers(src any) bool {
	switch s := src.(type) {
	case *VerifiedSource:
		return FindsAllProducers(s.source)
	case *MultiSource:
		for _, member := range s.sources {
			if !FindsAllProducers(member) {
				return false
			}
		}
		return true
	}
	if r, ok := src.(interface{ ProducerLookupUnsupported() bool }); ok && r.ProducerLookupUnsupported() {
		return false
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

// producingSubjects returns the sha256 subject seeds of every attestation in
// the collection that produced one of the wanted leaves. The collection's
// inline leaves must rebuild to their signed roots first. An attestor that
// produced a leaf but names no subjects of its own (a raw product decoded
// without the plugin, whose files came from a detached inventory) is
// identified by the statement's `<type>/tree:products` subject.
func producingSubjects(ce *CollectionEnvelope, want map[string]struct{}) []string {
	c := &ce.Collection
	if c.VerifyInlineLeaves() != nil {
		return nil
	}
	var out []string
	add := func(v string) {
		if v != "" {
			out = append(out, cryptoutil.SubjectDigestKey("sha256", strings.ToLower(v)))
		}
	}
	for _, att := range c.Attestations {
		producer, ok := att.Attestation.(attestation.Producer)
		if !ok || !producedAny(producer, want) {
			continue
		}
		if subjecter, ok := att.Attestation.(attestation.Subjecter); ok {
			for _, ds := range subjecter.Subjects() {
				add(ds[cryptoutil.DigestValue{Hash: crypto.SHA256}])
			}
			continue
		}
		treeSubject := attestation.ResolveLegacyType(att.Type) + "/tree:products"
		for _, sub := range ce.Statement.Subject {
			if sub.Name == treeSubject {
				add(sub.Digest["sha256"])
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
