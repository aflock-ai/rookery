// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
)

// TraceLookup resolves a command-run trace companion (predicateType) by the
// sha256 its skeleton signs, through the caller's existing source and never a
// URL from evidence. Each candidate's predicate bytes are hashed and compared to
// the digest, so a store that returns the wrong object, or a tampered one, is
// ignored. Every candidate the source returned is inspected: they are already
// in memory, and a cap on inspection is one an uploader can fill with decoys
// under the companion's digest so the real one is never reached.
// maxBytes bounds a body before it is kept. A found body is cached up to
// maxCachedTraces bodies and maxRetainedTraceBytes in all, and a digest the store answered without a match is
// remembered, so a verify asks the store once per digest. The cache bound limits
// what is retained, never what is looked up: past it a valid companion is still
// fetched and returned, so how many digests came first cannot refuse evidence.
// A store error is not remembered as a miss.
func TraceLookup(ctx context.Context, src Sourcer, predicateType string, maxBytes int) func(string) ([]byte, bool) {
	cache := map[string][]byte{}
	missed := map[string]struct{}{}
	retained := 0
	return func(digest string) ([]byte, bool) {
		if body, ok := cache[digest]; ok {
			return body, true
		}
		if _, ok := missed[digest]; ok {
			return nil, false
		}
		if src == nil || !validInventoryDigest(digest) {
			return nil, false
		}
		candidates, err := src.SearchByPredicateType(ctx, []string{predicateType}, []string{digest})
		if err != nil {
			log.Debugf("trace companion lookup %s: %v", digest, err)
			return nil, false
		}
		body, ok := traceAmong(candidates, predicateType, digest, maxBytes)
		if !ok {
			missed[digest] = struct{}{}
			log.Debugf("trace companion lookup %s: no exact match among %d candidates", digest, len(candidates))
			return nil, false
		}
		if len(cache) < maxCachedTraces && len(body) <= maxRetainedTraceBytes-retained {
			cache[digest] = body
			retained += len(body)
		}
		return body, true
	}
}

// traceAmong returns the predicate of the first candidate of predicateType, at
// most maxBytes long, whose bytes hash to digest. Every candidate is inspected.
func traceAmong(candidates []StatementEnvelope, predicateType, digest string, maxBytes int) ([]byte, bool) {
	for _, candidate := range candidates {
		var stmt intoto.Statement
		if err := json.Unmarshal(candidate.Envelope.Payload, &stmt); err != nil || stmt.PredicateType != predicateType {
			continue
		}
		if len(stmt.Predicate) == 0 || len(stmt.Predicate) > maxBytes {
			continue
		}
		sum := sha256.Sum256(stmt.Predicate)
		if hex.EncodeToString(sum[:]) == digest {
			return stmt.Predicate, true
		}
	}
	return nil, false
}

// maxCachedTraces bounds how many found companions one TraceLookup retains.
const maxCachedTraces = 128

// maxRetainedTraceBytes bounds the bytes of the companions one TraceLookup
// retains, the policyverify lookup's budget: 128 companions at the decoder's
// 512 MiB ceiling would otherwise hold 64 GiB. Past it a companion is still
// returned, uncached. A variable so a test can reach it without the bytes.
var maxRetainedTraceBytes = 512 << 20
