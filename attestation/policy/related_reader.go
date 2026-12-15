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

package policy

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// RelatedStatement is one statement an external's related option counts for
// a key: its signed predicate (numbers kept exact, as json.Number), its signed
// timeVerified and the sha256 of its statement.
type RelatedStatement struct {
	Predicate       map[string]interface{}
	TimeVerified    time.Time
	StatementDigest string
}

// ErrNoRelated is an external that does not exist or declares no related
// option: there is no selection to read.
var ErrNoRelated = errors.New("the external declares no related option")

// The pool. relatedCache.into reads the change-digest search plus `already`,
// the statements the verify's own search returned for the external's type. A
// statement of `already` is counted only when it carries the subject
// SubjectPrefix+key with digest sha256(key) (relatedSelection), and the
// change-digest search returns every statement carrying that digest, so over
// one source the search alone is a superset of what `already` adds: the reader
// and the engine count the same statements
// (TestRelatedStatements_AlreadyAddsNothingTheSearchMisses).

// RelatedStatements reads, through src, every statement the named external's
// related option counts for key, oldest first: the selection the engine hands
// that external's rego as input.related (relatedSelection: the external's
// signed type, the subject SubjectPrefix+key with digest sha256(key), a signer
// one of its functionaries accepts), with no candidate left out. A caller
// outside verification (judge's land-time person gate) reads exactly what the
// engine counts, never a copy of the rules. A search that fails, or a
// statement it cannot order, is an error: an unread history is not an empty
// one.
func (p Policy) RelatedStatements(ctx context.Context, src source.VerifiedSourcer, external, key string) ([]RelatedStatement, error) {
	ext, ok := p.ExternalAttestations[external]
	if !ok || ext.Related == nil {
		return nil, fmt.Errorf("%w: %q", ErrNoRelated, external)
	}
	if src == nil || key == "" {
		return nil, fmt.Errorf("external attestation %q: related: no source or no key", external)
	}
	trustBundles, err := p.TrustBundles()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(key))
	digest := hex.EncodeToString(sum[:])
	found, err := src.SearchByPredicateType(ctx, externalPredicateTypes(ext.PredicateType), []string{"sha256:" + digest})
	if err != nil {
		return nil, fmt.Errorf("%w: external attestation %q: related: searching the statements of key %q: %w", ErrEvidenceUnavailable, external, key, err)
	}
	entries, err := relatedSelection(ctx, nil, found, ext, key, digest, trustBundles, "")
	if err != nil {
		return nil, fmt.Errorf("external attestation %q: related: %w", external, err)
	}
	out := make([]RelatedStatement, 0, len(entries))
	for _, e := range entries {
		pred, _ := e.fact["predicate"].(map[string]interface{})
		out = append(out, RelatedStatement{Predicate: pred, TimeVerified: e.at, StatementDigest: e.digest})
	}
	return out, nil
}

// VerifiedSourceFor wraps src so each statement's verifiers are those the
// policy's own public keys, roots, intermediates and timestamp authorities
// accept: the trust the engine verifies the policy's evidence under
// (plugins/attestors/policyverify builds the same, with KMS options this
// reader has no use for). Public keys that need a KMS provider are refused.
func (p Policy) VerifiedSourceFor(src source.Sourcer) (*source.VerifiedSource, error) {
	pubKeysByID, err := p.PublicKeyVerifiers(nil)
	if err != nil {
		return nil, fmt.Errorf("policy public keys: %w", err)
	}
	pubkeys := make([]cryptoutil.Verifier, 0, len(pubKeysByID))
	for _, k := range pubKeysByID {
		pubkeys = append(pubkeys, k)
	}
	bundles, err := p.TrustBundles()
	if err != nil {
		return nil, fmt.Errorf("policy trust bundles: %w", err)
	}
	var roots, intermediates []*x509.Certificate
	for _, b := range bundles {
		roots = append(roots, b.Root)
		intermediates = append(intermediates, b.Intermediates...)
	}
	tsas, err := p.TimestampAuthorityTrustBundles()
	if err != nil {
		return nil, fmt.Errorf("policy timestamp authorities: %w", err)
	}
	verifiers := make([]timestamp.TimestampVerifier, 0, len(tsas))
	for _, t := range tsas {
		certs := append([]*x509.Certificate{t.Root}, t.Intermediates...)
		verifiers = append(verifiers, timestamp.NewVerifier(timestamp.VerifyWithCerts(certs)))
	}
	return source.NewVerifiedSource(src, append([]dsse.VerificationOption{
		dsse.VerifyWithVerifiers(pubkeys...),
		dsse.VerifyWithRoots(roots...),
		dsse.VerifyWithIntermediates(intermediates...),
		dsse.VerifyWithTimestampVerifiers(verifiers...),
	}, LeafAlgorithmOptions(bundles)...)...), nil
}
