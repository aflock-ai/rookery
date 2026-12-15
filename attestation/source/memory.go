// Copyright 2022 The Witness Contributors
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
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
)

type ErrDuplicateReference string

func (e ErrDuplicateReference) Error() string {
	return fmt.Sprintf("references may only appear once in a memory source: %v", string(e))
}

type MemorySource struct {
	mu                         sync.RWMutex
	envelopesByReference       map[string]CollectionEnvelope
	referencesByCollectionName map[string][]string
	subjectDigestsByReference  map[string]map[string]struct{}
	attestationsByReference    map[string]map[string]struct{}
}

func NewMemorySource() *MemorySource {
	return &MemorySource{
		envelopesByReference:       make(map[string]CollectionEnvelope),
		referencesByCollectionName: make(map[string][]string),
		subjectDigestsByReference:  make(map[string]map[string]struct{}),
		attestationsByReference:    make(map[string]map[string]struct{}),
	}
}

func (s *MemorySource) LoadFile(path string) error {
	f, err := os.Open(path) //nolint:gosec // G304: path is provided by the caller
	if err != nil {
		return err
	}

	defer func() { _ = f.Close() }()
	return s.LoadReader(path, f)
}

func (s *MemorySource) LoadReader(reference string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}

	return s.LoadBytes(reference, data)
}

func (s *MemorySource) LoadBytes(reference string, data []byte) error {
	env := dsse.Envelope{}
	if err := json.Unmarshal(data, &env); err != nil {
		return err
	}

	stored := evidenceseal.StoredOf(data)
	return s.loadEnvelope(reference, env, &stored)
}

func (s *MemorySource) LoadEnvelope(reference string, env dsse.Envelope) error {
	return s.loadEnvelope(reference, env, nil)
}

// loadEnvelope indexes env; stored names the bytes it was read from, or is
// nil when the caller handed a decoded envelope.
func (s *MemorySource) loadEnvelope(reference string, env dsse.Envelope, stored *evidenceseal.Stored) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.envelopesByReference[reference]; ok {
		return ErrDuplicateReference(reference)
	}

	collEnv, err := EnvelopeToCollectionEnvelope(reference, env)
	if err != nil {
		return err
	}
	collEnv.Stored = stored

	s.envelopesByReference[reference] = collEnv
	s.referencesByCollectionName[collEnv.Collection.Name] = append(s.referencesByCollectionName[collEnv.Collection.Name], reference)
	// Build the subject-match index. sub.Digest is keyed by ALGORITHM name
	// (e.g. "sha256", "sha1", "gitoid:sha256") with the hex/URI value as the
	// map value. Only index a digest whose algorithm is collision-resistant
	// AND whose value is well-formed for that algorithm — this keeps SHA-1
	// (chosen-prefix collidable) and malformed/wrong-length values out of the
	// matchable set, so they cannot anchor a subject match and enable artifact
	// substitution. See cryptoutil.IsMatchableSubjectDigest and finding S1.
	//
	// The scope comes from the SAME decoded envelope as the subjects, so the
	// git-commit SHA-1 arm is available only to a collection that actually
	// carries a git attestation — not to anything that merely names a subject
	// "commithash:<sha1>". This index is built BEFORE any signature check, so
	// nothing here is trusted; the same pairing is re-derived from the signed
	// payload in VerifiedSource, which is the decision that counts.
	//
	// The index is keyed by algorithm:value (cryptoutil.SubjectDigestKey), and
	// queries are normalized the same way, so a value recorded under one
	// algorithm can never answer a query for another (#9816).
	scope := collEnv.SubjectMatchScope()
	subDigestIndex := make(map[string]struct{})
	for _, sub := range collEnv.Statement.Subject {
		for algorithm, digest := range sub.Digest {
			if !scope.IsMatchableSubjectDigest(sub.Name, algorithm, digest) {
				continue
			}
			subDigestIndex[cryptoutil.SubjectDigestKey(algorithm, digest)] = struct{}{}
		}
	}

	s.subjectDigestsByReference[reference] = subDigestIndex
	attestationIndex := make(map[string]struct{})
	for _, att := range collEnv.Collection.Attestations {
		// Index every spelling of the type (a witness.dev alias, a renamed
		// type, #11397) so a policy naming any of them finds the attestation.
		for _, spelling := range attestation.EquivalentTypes(att.Type) {
			attestationIndex[spelling] = struct{}{}
		}
	}

	s.attestationsByReference[reference] = attestationIndex
	return nil
}

func (s *MemorySource) Search(ctx context.Context, collectionName string, subjectDigests, attestations []string) ([]CollectionEnvelope, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	matches := make([]CollectionEnvelope, 0)
	for _, ref := range s.referencesByCollectionName[collectionName] {
		env, ok := s.envelopesByReference[ref]
		if !ok {
			continue
		}

		if !s.matchesSubjects(ref, subjectDigests) {
			continue
		}

		if !s.matchesAttestations(ref, attestations) {
			continue
		}

		matches = append(matches, env)
	}

	return matches, nil
}

// matchesSubjects decides whether a loaded collection (ref) satisfies a
// subject-digest query.
//
// An EMPTY query (len(subjectDigests) == 0) means the caller asked for no
// specific artifact — e.g. a subject-agnostic probe, a whole-policy walk, or
// the diagnoseEmptyCollectionResult re-probe. In that case every collection
// matches, including subjectless ones (env-only / SBOM-only steps).
//
// A NON-EMPTY query means the caller is asking "does this collection attest
// THIS specific artifact?" That can only be answered yes if the collection
// actually carries one of the queried subject digests. A subjectless
// collection carries none, so it must NOT match — otherwise a legitimately
// signed but subjectless collection could be replayed to "verify" an
// arbitrary, never-attested artifact (artifact substitution; this is the
// fail-open closed by memory_subjectless_test.go).
func (s *MemorySource) matchesSubjects(ref string, subjectDigests []string) bool {
	if len(subjectDigests) == 0 {
		return true
	}
	indexSubjects := s.subjectDigestsByReference[ref]
	for _, digest := range subjectDigests {
		if _, ok := indexSubjects[cryptoutil.NormalizeSubjectSeed(digest)]; ok {
			return true
		}
	}
	return false
}

// matchesAttestations checks if all expected attestations appear in the reference.
func (s *MemorySource) matchesAttestations(ref string, attestations []string) bool {
	indexAttestations := s.attestationsByReference[ref]
	for _, att := range attestations {
		if _, ok := indexAttestations[att]; !ok {
			return false
		}
	}
	return true
}

// SearchByPredicateType returns loaded envelopes whose statement predicateType
// is in predicateTypes AND whose subject digests intersect subjectDigests.
// Used by the policy engine for external-attestation verification — see
// issue #39.
//
// For each match, SearchByPredicateType looks up a typed factory via
// attestation.FactoryByType(predicateType); when none is registered it falls
// back to attestation.NewRawAttestation wrapping the raw predicate JSON so
// Rego evaluation still has structured input.
//
// This path does NOT verify the envelope — verification happens later in the
// VerifiedSource path (or in the policy engine via external-attestation
// flow). No Verifiers are populated by this implementation.
func (s *MemorySource) SearchByPredicateType(ctx context.Context, predicateTypes []string, subjectDigests []string) ([]StatementEnvelope, error) {
	return s.SearchByPredicateTypeWithOptions(ctx, predicateTypes, subjectDigests, PredicateSearchOptions{})
}

// SearchByPredicateTypeWithOptions is SearchByPredicateType whose subject
// pre-filter also keeps a statement that names a requested digest through a
// declared commit subject (PredicateSearchOptions.CommitSubjects). The index
// never holds SHA-1 values, so without this the VerifiedSource guard would
// never see the candidate it is allowed to admit. Nothing here is trusted:
// the verdict is re-derived from the signed payload in VerifiedSource.
func (s *MemorySource) SearchByPredicateTypeWithOptions(_ context.Context, predicateTypes []string, subjectDigests []string, opts PredicateSearchOptions) ([]StatementEnvelope, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	predicateSet := make(map[string]struct{}, len(predicateTypes))
	for _, pt := range predicateTypes {
		predicateSet[pt] = struct{}{}
	}

	matches := make([]StatementEnvelope, 0)
	for ref, env := range s.envelopesByReference {
		if _, ok := predicateSet[env.Statement.PredicateType]; !ok {
			continue
		}
		if !s.matchesSubjects(ref, subjectDigests) && !declaredCommitSubjectPrefilter(env.Statement, subjectDigests, opts) {
			continue
		}

		se := StatementEnvelope{
			Envelope:  env.Envelope,
			Statement: env.Statement,
			Reference: ref,
			Stored:    env.Stored,
		}

		if factory, ok := attestation.FactoryByType(env.Statement.PredicateType); ok {
			typed := factory()
			if err := json.Unmarshal(env.Statement.Predicate, typed); err != nil {
				// Fall back to RawAttestation on unmarshal error — the rego
				// layer can still evaluate against the raw predicate JSON.
				se.Errors = append(se.Errors, fmt.Errorf("typed factory unmarshal failed, falling back to raw: %w", err))
				se.Attestor = attestation.NewRawAttestation(env.Statement.PredicateType, env.Statement.Predicate)
			} else {
				se.Attestor = typed
			}
		} else {
			se.Attestor = attestation.NewRawAttestation(env.Statement.PredicateType, env.Statement.Predicate)
		}

		matches = append(matches, se)
	}

	return matches, nil
}
