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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
)

// An external with Related reads, beside its own candidate, the other signed
// statements of its predicate type that belong to the same thing as the
// candidate: the earlier code reviews of one change (judge
// docs/design/planned/review-severity-stability.md, decision 7). The key is
// read from the candidate's SIGNED predicate at Paths, joined by "/", and a
// related statement must carry the subject SubjectPrefix+key with digest
// sha256(key), be signed by one of the external's functionaries and have a
// signed RFC 3339 predicate.timeVerified. The rego reads them as
// input.related, oldest first by (timeVerified, statementDigest), and the
// candidate's own (timeVerified, statementDigest) as input.self. A search
// that fails refuses the candidate: an unread history is not an empty one.

// Related names the key and the subject a related statement carries.
// +kubebuilder:object:generate=true
type Related struct {
	// Paths are dotted paths of strings in the candidate's predicate. The key
	// is their values joined by "/"; a candidate missing any has no key, and
	// input.related is empty. The join is unambiguous only when no value but
	// the last can hold a "/": code-review's repository is owner/name and its
	// change id a UUID, so repository/changeId reads one way. A policy keying
	// by other fields must hold its producer to the same.
	Paths []string `json:"paths" jsonschema:"title=Paths,description=Dotted paths of strings in the candidate predicate whose values joined by / are the key"`
	// SubjectPrefix is the subject name a related statement carries before
	// the key; its digest is sha256 of the key.
	SubjectPrefix string `json:"subjectPrefix" jsonschema:"title=Subject Prefix,description=Absolute URL ending in : that a related statement's subject name starts with; the key follows"`
}

const (
	relatedContextKey     = "__related__"
	relatedSelfContextKey = "__relatedSelf__"
)

// validateRelated refuses a related external the engine cannot decide: one
// without signerInput (its rego input is the bare predicate), with no or an
// empty path, a prefix that is not an absolute URL ending in ':', or one that
// is also keyed by evidence or carries AI policies.
func (p Policy) validateRelated() error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if ext.Related == nil {
			continue
		}
		bad := func(format string, args ...any) error {
			return fmt.Errorf("external attestation %q: related: %s", name, fmt.Sprintf(format, args...))
		}
		switch {
		case !ext.SignerInput:
			return bad("needs signerInput: the related statements are read as input.related")
		case ext.SubjectFrom != nil:
			return bad("does not combine with subjectFrom")
		case len(ext.AiPolicies) > 0:
			return bad("AI policies are not supported")
		}
		if err := ext.Related.shape(); err != nil {
			return bad("%v", err)
		}
	}
	return nil
}

// shape refuses no or an empty path, and a prefix that is not an absolute URL
// ending in ':'.
func (r *Related) shape() error {
	if len(r.Paths) == 0 {
		return fmt.Errorf("names no path")
	}
	for i, path := range r.Paths {
		if path == "" || strings.HasPrefix(path, ".") || strings.HasSuffix(path, ".") || strings.Contains(path, "..") {
			return fmt.Errorf("path %d %q is not a dotted path", i, path)
		}
	}
	u, err := url.Parse(r.SubjectPrefix)
	if err != nil || !u.IsAbs() || u.Host == "" || !strings.HasSuffix(r.SubjectPrefix, ":") || strings.ContainsAny(r.SubjectPrefix, " \t\n") {
		return fmt.Errorf("subjectPrefix %q is not an absolute URL ending in ':'", r.SubjectPrefix)
	}
	return nil
}

// relatedEntry is one related statement as the rego reads it.
type relatedEntry struct {
	at     time.Time
	digest string
	fact   map[string]interface{}
}

// relatedCache is one verify's related evidence. A source may return each
// statement once per verify (ArchivistaSource's predicate seen-set), so a
// statement fetched under one key, or by the verify's own search, is absent
// from every later search: pool keeps every envelope fetched for a predicate
// type, and each candidate's history is drawn from the whole pool by subject.
// searched records which (type, key) searches already ran.
type relatedCache struct {
	pool     map[string][]source.StatementEnvelope
	searched map[string]bool
	seeded   map[string]bool
}

func newRelatedCache() *relatedCache {
	return &relatedCache{pool: map[string][]source.StatementEnvelope{}, searched: map[string]bool{}, seeded: map[string]bool{}}
}

// into adds input.related and input.self for env to regoCtx (the external's
// signer context, never nil for a related external). already is what the
// verify's own search returned for this type: the seen-set keeps those
// statements out of the related search, so they are considered here too.
func (c *relatedCache) into(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation, env source.StatementEnvelope, already []source.StatementEnvelope, trustBundles map[string]TrustBundle, regoCtx map[string]interface{}) error {
	selfAt, err := signedTimeVerified(env.Envelope.Payload)
	if err != nil {
		return fmt.Errorf("external attestation %q: related: the candidate %w", name, err)
	}
	selfDigest := payloadDigest(env.Envelope.Payload)
	regoCtx[relatedSelfContextKey] = map[string]interface{}{timeVerifiedKey: selfAt.UTC().Format(time.RFC3339Nano), statementDigestKey: selfDigest}
	regoCtx[relatedContextKey] = []interface{}{}
	key, ok := relatedKey(env.Envelope.Payload, ext.Related.Paths)
	if !ok {
		return nil
	}
	sum := sha256.Sum256([]byte(key))
	digest := hex.EncodeToString(sum[:])
	typ := attestation.ResolveLegacyType(ext.PredicateType)
	if err := c.fetch(ctx, vo, name, ext, typ, key, digest, already); err != nil {
		return err
	}
	entries, err := relatedSelection(ctx, vo.cutoff, c.pool[typ], ext, key, digest, trustBundles, selfDigest)
	if err != nil {
		return fmt.Errorf("external attestation %q: related: %w", name, err)
	}
	list := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		list = append(list, e.fact)
	}
	regoCtx[relatedContextKey] = list
	return nil
}

// relatedSelection is the statements of pool that ext counts as related for
// key, oldest first by (signed timeVerified, statement digest): of the
// external's signed type, carrying the subject SubjectPrefix+key with digest,
// and signed by one of its functionaries; each payload once, and never the one
// whose digest is skip (the candidate itself; "" skips none). It is the one
// selection the engine's input.related and RelatedStatements both read.
func relatedSelection(ctx context.Context, cutoff *algorithmCutoff, pool []source.StatementEnvelope, ext ExternalAttestation, key, digest string, trustBundles map[string]TrustBundle, skip string) ([]relatedEntry, error) {
	var entries []relatedEntry
	counted := map[string]bool{}
	for _, other := range pool {
		d := payloadDigest(other.Envelope.Payload)
		// A digest is counted once it passed: a copy of the same payload under
		// a signer no functionary accepts must not hide an accepted copy. Every
		// copy's signers are decided before the digest is looked up, so which
		// copy the source listed first never decides whether a record that
		// could not be read ends the verify (#25825).
		if (skip != "" && d == skip) || !signedTypeIs(other.Envelope.Payload, ext.PredicateType) || !carriesSubject(other.Envelope.Payload, ext.Related.SubjectPrefix+key, digest) || !signedByFunctionary(ctx, cutoff, other, ext.PredicateType, ext.Functionaries, trustBundles) || counted[d] {
			continue
		}
		counted[d] = true
		e, err := relatedFact(other.Envelope.Payload, d)
		if err != nil {
			return nil, fmt.Errorf("statement %s %w", d, err)
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].at.Equal(entries[j].at) {
			return entries[i].at.Before(entries[j].at)
		}
		return entries[i].digest < entries[j].digest
	})
	return entries, nil
}

// fetch seeds the type's pool with what the verify's own search returned,
// once, and searches the key once.
func (c *relatedCache) fetch(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation, typ, key, digest string, already []source.StatementEnvelope) error {
	if !c.seeded[typ] {
		c.pool[typ] = append(c.pool[typ], already...)
		c.seeded[typ] = true
	}
	searchKey := typ + "\x00" + digest
	if c.searched[searchKey] {
		return nil
	}
	// The engine carries requested digests as algorithm:value keys (#9816).
	found, err := vo.verifiedSource.SearchByPredicateType(ctx, externalPredicateTypes(ext.PredicateType), []string{"sha256:" + digest})
	if err != nil {
		return fmt.Errorf("%w: external attestation %q: related: searching the statements of key %q: %w", ErrEvidenceUnavailable, name, key, err)
	}
	c.searched[searchKey] = true
	c.pool[typ] = append(c.pool[typ], found...)
	return nil
}

// relatedFact reads one related statement's signed time and predicate. The
// predicate comes from the signed payload, never the decoded copy beside it,
// and a signed integer reaches the rego exactly.
func relatedFact(payload []byte, d string) (relatedEntry, error) {
	at, err := signedTimeVerified(payload)
	if err != nil {
		return relatedEntry{}, err
	}
	var signed struct {
		Predicate map[string]interface{} `json:"predicate"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&signed); err != nil {
		return relatedEntry{}, fmt.Errorf("predicate does not decode: %w", err)
	}
	if signed.Predicate == nil {
		return relatedEntry{}, fmt.Errorf("has no predicate object")
	}
	return relatedEntry{at: at, digest: d, fact: map[string]interface{}{
		"predicate": signed.Predicate, timeVerifiedKey: at.UTC().Format(time.RFC3339Nano), statementDigestKey: d,
	}}, nil
}

// relatedKey reads each path from the signed predicate and joins the values,
// or reports that the candidate names no key (a path absent, empty or not a
// string).
func relatedKey(payload []byte, paths []string) (string, bool) {
	parts := make([]string, 0, len(paths))
	for _, p := range paths {
		v, ok, err := signedString(payload, append([]string{"predicate"}, strings.Split(p, ".")...)...)
		if err != nil || !ok || v == "" {
			return "", false
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, "/"), true
}

// signedTimeVerified reads predicate.timeVerified from the signed payload.
func signedTimeVerified(payload []byte) (time.Time, error) {
	tv, ok, err := signedString(payload, "predicate", "timeVerified")
	if err != nil || !ok {
		return time.Time{}, fmt.Errorf("has no signed predicate.timeVerified")
	}
	t, err := time.Parse(time.RFC3339Nano, tv)
	if err != nil {
		return time.Time{}, fmt.Errorf("has predicate.timeVerified %q, not RFC 3339", tv)
	}
	return t, nil
}

func payloadDigest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// carriesSubject reports whether the SIGNED statement names exactly name with
// sha256 digest as one of its subjects: the decoded copy beside the envelope is
// not what was signed.
func carriesSubject(payload []byte, name, digest string) bool {
	var stmt struct {
		Subject []intoto.Subject `json:"subject"`
	}
	if json.Unmarshal(payload, &stmt) != nil {
		return false
	}
	for _, s := range stmt.Subject {
		if s.Name == name && s.Digest["sha256"] == digest {
			return true
		}
	}
	return false
}

// signedTypeIs reports whether the SIGNED statement's predicateType is the
// external's type or one of its equivalent spellings: the source's filter is
// not taken on trust.
func signedTypeIs(payload []byte, predicateType string) bool {
	t, ok, err := signedString(payload, "predicateType")
	if err != nil || !ok {
		return false
	}
	for _, want := range externalPredicateTypes(predicateType) {
		if t == want {
			return true
		}
	}
	return false
}

// signedByFunctionary reports whether a verifier of env satisfies one of the
// external's functionaries, as the candidate's own must, node-record rule
// included (boundary_signer.go), and the algorithm cutoff admits it.
func signedByFunctionary(ctx context.Context, cutoff *algorithmCutoff, env source.StatementEnvelope, predicateType string, functionaries []Functionary, trustBundles map[string]TrustBundle) bool {
	if len(env.Errors) > 0 && len(env.Verifiers) == 0 {
		return false
	}
	var matched []cryptoutil.Verifier
	for _, v := range env.Verifiers {
		if len(admitExternalSigner(predicateType, functionaries, v, trustBundles)) == 0 {
			matched = append(matched, v)
		}
	}
	// The algorithm cutoff decides the matched signers, as the candidate's
	// own (#25825).
	matched, _, _ = cutoff.admitSigners(ctx, matched, nil, env.Stored)
	return len(matched) > 0
}
