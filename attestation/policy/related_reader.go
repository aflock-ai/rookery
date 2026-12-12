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
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/attestation/source"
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
	entries, err := relatedSelection(found, ext, key, digest, trustBundles, "")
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
