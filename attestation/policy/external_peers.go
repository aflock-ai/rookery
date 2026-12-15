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
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
)

// An external with Peers reads, beside its own candidate, every other
// candidate the engine admits for the same verify: the same search, held to
// the same checks a candidate passes before its rego runs (admitCandidate).
// The rego reads them as input.peers, oldest first by (signed timeVerified,
// statement digest), each with its predicate, read from the signed payload,
// and its functionary-matched signers in input.signers' shape; input.self is
// the candidate's own (timeVerified, statementDigest). A peer that fails its
// own rego is still a peer. Judge's code review reads it so a person's
// approval of a head is held to the agent review it answers
// (docs/design/planned/review-approval-resolves-criticals.md). Unlike
// Related, the key is the subject the engine already binds, never a value the
// candidate's signer chose.

const peersContextKey = "__peers__"

// statementDigestKey names a statement's sha256 in input.related, input.peers and input.self.
const statementDigestKey = "statementDigest"

// timeVerifiedKey names a statement's signed time in the same inputs.
const timeVerifiedKey = "timeVerified"

// admitCandidate applies, to one envelope of an external's search, every
// check that comes before its rego. unbound reports an envelope that is not
// about this verify (err says why); otherwise a non-nil err rejects it. at is
// the time a nested external orders it by, zero for any other external.
func admitCandidate(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation, env source.StatementEnvelope, declared []string, trustBundles map[string]TrustBundle, now time.Time) (valid []cryptoutil.Verifier, at time.Time, unbound bool, err error) {
	// If the source reported envelope-level errors (e.g. signature
	// verification failure), surface them as a rejection. A statement
	// whose signed subjects do not name the requested subject (the
	// verified source's substitution guard) is not about this verify
	// at all: it is unbound, not rejected.
	if len(env.Errors) > 0 && len(env.Verifiers) == 0 {
		reason := errors.Join(env.Errors...)
		if reason == nil {
			// Errors holding only nils still means no verifier: never an admission.
			reason = errors.New("the source reported envelope errors and no verifier")
		}
		return nil, at, errors.Is(reason, source.ErrExternalSubjectNotRequested), reason
	}

	// The shared search admitted this candidate under the prefixes of
	// every external of this type. Hold it to THIS external's own
	// declaration, from the signed payload; a candidate that only some
	// other external's commitSubject admits is not about this verify
	// for this external.
	if len(declared) > 0 {
		if err := source.MatchExternalSubjects(env.Envelope.Payload, vo.subjectDigests, ext.PredicateType, ext.CommitSubject); err != nil {
			return nil, at, true, err
		}
	}

	// Commit binding, before the functionary, Rego and AI checks: an
	// envelope not bound to the commit under evaluation is not evidence
	// for this verify, so it can neither satisfy the external nor reach
	// a step's input.external (and is not disclosed to an AI provider).
	// Nor can it FAIL the external: it is unbound, and an external
	// whose every candidate is unbound is treated as not found.
	if vo.commitBinding != "" {
		bound := ext
		bound.Name = name
		if err := checkExternalCommitBinding(bound, env, vo.commitBinding); err != nil {
			return nil, at, true, err
		}
	}

	// Functionary validation: at least one verifier must match at
	// least one functionary, and a node record's signer must be the
	// node (boundary_signer.go).
	var functionaryErrs []error
	for _, verifier := range env.Verifiers {
		if causes := admitExternalSigner(ext.PredicateType, ext.Functionaries, verifier, trustBundles); len(causes) > 0 {
			functionaryErrs = append(functionaryErrs, causes...)
			continue
		}
		valid = append(valid, verifier)
	}
	if len(valid) == 0 {
		return nil, at, false, ErrNoFunctionaryMatched{External: name, Causes: functionaryErrs}
	}

	// The algorithm cutoff decides each matched signer, as a step's triage
	// does (#25825): a refused one counts nowhere, and its key id's
	// timestamps leave with it, so a nested external's time is a live
	// signer's. A read that failed ends the verify with no verdict.
	valid, env.VerifiedTimestampsByKeyID, err = vo.cutoff.admitSigners(ctx, valid, env.VerifiedTimestampsByKeyID, env.Stored)
	if len(valid) == 0 {
		return nil, at, false, err
	}

	if ext.latestDecides() {
		at, unbound, err = admitExternal(ext, env, valid, now)
		if unbound || err != nil {
			return nil, at, unbound, err
		}
	}
	return valid, at, false, nil
}

// peerEntry is one admitted candidate as a peer's rego reads it.
type peerEntry struct {
	at     time.Time
	digest string
	fact   map[string]interface{}
}

// admittedPeers is every envelope of the search admitCandidate admits, once
// per payload, oldest first by (signed time, statement digest). Copies of one
// payload under different signatures are one peer whose signers are every
// copy's, so which copy the source listed first never changes what a rule
// reads about who signed it. An admitted envelope whose predicate cannot be
// read is an error: a history with a hole is not a shorter history.
func admittedPeers(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation, envelopes []source.StatementEnvelope, declared []string, trustBundles map[string]TrustBundle, now time.Time) ([]peerEntry, error) {
	var out []peerEntry
	byDigest := map[string]int{}
	signers := map[string][]cryptoutil.Verifier{}
	for _, env := range envelopes {
		valid, at, unbound, err := admitCandidate(ctx, vo, name, ext, env, declared, trustBundles, now)
		if unbound || err != nil {
			continue
		}
		d := payloadDigest(env.Envelope.Payload)
		signers[d] = append(signers[d], valid...)
		if _, ok := byDigest[d]; ok {
			continue
		}
		e, err := relatedFact(env.Envelope.Payload, d)
		if err != nil {
			return nil, fmt.Errorf("external attestation %q: peers: admitted statement %s %w", name, d, err)
		}
		e.fact[timeVerifiedKey] = at.UTC().Format(time.RFC3339Nano)
		byDigest[d] = len(out)
		out = append(out, peerEntry{at: at, digest: d, fact: e.fact})
	}
	for d, i := range byDigest {
		out[i].fact["signers"] = factList(dedupeVerifiers(signers[d]))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].at.Equal(out[j].at) {
			return out[i].at.Before(out[j].at)
		}
		return out[i].digest < out[j].digest
	})
	return out, nil
}

// dedupeVerifiers keeps one verifier per key id, in first-seen order, so a
// signer listed by two copies of one payload is one signer.
func dedupeVerifiers(vs []cryptoutil.Verifier) []cryptoutil.Verifier {
	seen := map[string]bool{}
	out := make([]cryptoutil.Verifier, 0, len(vs))
	for _, v := range vs {
		kid, err := v.KeyID()
		if err == nil && seen[kid] {
			continue
		}
		if err == nil {
			seen[kid] = true
		}
		out = append(out, v)
	}
	return out
}

// peersInto writes input.peers (every peer but env itself) and input.self
// for env into regoCtx, the external's signer context.
func peersInto(env source.StatementEnvelope, peers []peerEntry, regoCtx map[string]interface{}) {
	self := payloadDigest(env.Envelope.Payload)
	list := make([]interface{}, 0, len(peers))
	for _, p := range peers {
		if p.digest == self {
			regoCtx[relatedSelfContextKey] = map[string]interface{}{timeVerifiedKey: p.fact[timeVerifiedKey], statementDigestKey: self}
			continue
		}
		list = append(list, p.fact)
	}
	regoCtx[peersContextKey] = list
}

// validatePeers refuses a peers external the engine cannot decide: one
// without signerInput (its rego input is the bare predicate), one whose
// newest candidate does not decide (peers then have no order that means
// anything), and one keyed by evidence.
func (p Policy) validatePeers() error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if !ext.Peers {
			continue
		}
		switch {
		case !ext.SignerInput:
			return fmt.Errorf("external attestation %q: peers: needs signerInput: the peers are read as input.peers", name)
		case !ext.latestDecides():
			return fmt.Errorf("external attestation %q: peers: needs timestampConstraint or childPolicyDigest, so the newest candidate decides and peers are ordered by signed time", name)
		case ext.SubjectFrom != nil:
			return fmt.Errorf("external attestation %q: peers: does not combine with subjectFrom", name)
		}
	}
	return nil
}
