// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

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
	return TraceLookupTypes(ctx, src, []string{predicateType}, maxBytes)
}

// TraceLookupTypes is TraceLookup over several companion types, which one
// search asks for together (attestation.TraceCompanionTypes).
func TraceLookupTypes(ctx context.Context, src Sourcer, predicateTypes []string, maxBytes int) func(string) ([]byte, bool) {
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
		// A raw blob first: it is the same bytes with no envelope to decode,
		// and a store keyed by content has no decoys to step over. Only bytes
		// that hash to the digest are returned. A missing or unreadable blob
		// falls through to the companion envelope, which older producers
		// upload, so neither outcome is ever an answer by itself.
		body, ok, blobAnswered := traceBlob(ctx, src, digest, maxBytes)
		if !ok {
			var searched bool
			body, ok, searched = traceCompanion(ctx, src, predicateTypes, digest, maxBytes)
			if !ok {
				// Remember a miss only when both stores answered: a store
				// error is retried on the next ask.
				if searched && blobAnswered {
					missed[digest] = struct{}{}
				}
				return nil, false
			}
		}
		if len(cache) < maxCachedTraces && len(body) <= maxRetainedTraceBytes-retained {
			cache[digest] = body
			retained += len(body)
		}
		return body, true
	}
}

// traceBlob returns the blob that hashes to digest, when src serves blobs and
// has one. Any failure is "not here", never an answer: the caller then searches
// for the companion envelope. answered is false only when the store could not
// be read, so that miss is not remembered.
func traceBlob(ctx context.Context, src Sourcer, digest string, maxBytes int) (body []byte, found, answered bool) {
	body, err := fetchBlob(ctx, src, digest, maxBytes)
	switch {
	case err == nil:
		return body, true, true
	case blobAnswered(err):
		return nil, false, true
	default:
		log.Debugf("trace blob lookup %s: %v", digest, err)
		return nil, false, false
	}
}

// traceCompanion searches src for the companion envelope whose predicate
// hashes to digest. searched is false when the store could not answer, so the
// caller does not remember a store error as a miss.
func traceCompanion(ctx context.Context, src Sourcer, predicateTypes []string, digest string, maxBytes int) (body []byte, found, searched bool) {
	candidates, err := src.SearchByPredicateType(ctx, predicateTypes, []string{digest})
	if err != nil {
		log.Debugf("trace companion lookup %s: %v", digest, err)
		return nil, false, false
	}
	body, found = traceAmong(candidates, predicateTypes, digest, maxBytes)
	if !found {
		log.Debugf("trace companion lookup %s: no exact match among %d candidates", digest, len(candidates))
	}
	return body, found, true
}

// traceAmong returns the predicate of the first candidate of one of predicateTypes, at
// most maxBytes long, whose bytes hash to digest. Every candidate is inspected.
func traceAmong(candidates []StatementEnvelope, predicateTypes []string, digest string, maxBytes int) ([]byte, bool) {
	for _, candidate := range candidates {
		var stmt intoto.Statement
		if err := json.Unmarshal(candidate.Envelope.Payload, &stmt); err != nil || !slices.Contains(predicateTypes, stmt.PredicateType) {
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
