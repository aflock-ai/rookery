// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
)

// searchTrace resolves one trace companion by digest (#13551). The generic
// predicate search downloads every match at the client's 512 MiB cap and keeps
// them all in memory, and it shares the predicate seen-set, so an earlier search
// could hide the companion. This path is content addressed instead: it reads
// neither seen-set, downloads one envelope at a time under the companion's own
// wire bound, and stops at the first exact match. Every listed envelope may be
// tried: a cap on attempts is one an uploader fills with decoys under the
// companion's digest, so the real one is never reached.
func (s *ArchivistaSource) searchTrace(ctx context.Context, digest string) ([]StatementEnvelope, error) {
	ids, err := s.client.SearchGitoidsByPredicate(ctx, archivista.SearchGitoidByPredicateVariables{
		PredicateTypes: []string{attestation.TraceCompanionType}, SubjectDigests: []string{digest},
	})
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		env, err := s.client.DownloadBounded(ctx, id, attestation.MaxTraceCompanionEnvelopeBytes)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			lastErr = err
			continue
		}
		if stmt, ok := traceStatement(env, digest); ok {
			return []StatementEnvelope{{Envelope: env, Statement: stmt, Reference: id, Attestor: attestation.NewRawAttestation(attestation.TraceCompanionType, stmt.Predicate)}}, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("trace companion %s: no exact match among %d envelopes: %w", digest, len(ids), lastErr)
	}
	return nil, nil
}

// traceStatement accepts a companion envelope only when its statement is the
// trace type, a subject named for the trace carries digest, and the predicate
// hashes to digest, as signed or in the compact form json.Marshal gives it
// (the form policyverify binds). It grants no signer authority; callers still
// recheck the bytes and bind them to the signed skeleton.
func traceStatement(env dsse.Envelope, digest string) (intoto.Statement, bool) {
	if env.PayloadType != intoto.PayloadType || len(env.Payload) == 0 || len(env.Payload) > attestation.MaxTraceCompanionBytes+4096 {
		return intoto.Statement{}, false
	}
	var stmt intoto.Statement
	if err := json.Unmarshal(env.Payload, &stmt); err != nil || stmt.PredicateType != attestation.TraceCompanionType ||
		len(stmt.Predicate) == 0 || len(stmt.Predicate) > attestation.MaxTraceCompanionBytes {
		return intoto.Statement{}, false
	}
	named := false
	for _, subject := range stmt.Subject {
		if subject.Name == attestation.TraceCompanionSubject && subject.Digest["sha256"] == digest {
			named = true
		}
	}
	if !named {
		return intoto.Statement{}, false
	}
	if sha256Hex(stmt.Predicate) != digest && compactSHA256Hex(stmt.Predicate) != digest {
		return intoto.Statement{}, false
	}
	return stmt, true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func compactSHA256Hex(raw json.RawMessage) string {
	bound, err := json.Marshal(raw)
	if err != nil {
		return ""
	}
	return sha256Hex(bound)
}
