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
	"crypto"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// ErrFunctionaryThresholdNotMet rejects a collection that was signed by fewer
// distinct functionaries than the step's threshold. Missing describes each
// functionary no distinct signature satisfied, so the operator can see which
// signer to add.
type ErrFunctionaryThresholdNotMet struct {
	Step     string
	Required int
	Matched  int
	Missing  []string
	// Notes explains signatures that were set aside before matching, e.g. a
	// key with no timestamp that a timestampConstraint needs.
	Notes []string
}

func (e ErrFunctionaryThresholdNotMet) Error() string {
	msg := fmt.Sprintf("step %s requires signatures from %d distinct functionaries, each a different signer; found %d", e.Step, e.Required, e.Matched)
	if len(e.Missing) > 0 {
		msg += "; no distinct signature satisfied: " + strings.Join(e.Missing, ", ")
	}
	if len(e.Notes) > 0 {
		msg += " (" + strings.Join(e.Notes, "; ") + ")"
	}
	return msg
}

// validateThreshold refuses a threshold that can never be met, so a typo fails
// at load time instead of rejecting every collection at verify time.
func validateThreshold(step Step) error {
	if step.Threshold < 0 {
		return fmt.Errorf("threshold %d is negative", step.Threshold)
	}
	if step.Threshold > len(step.Functionaries) {
		return fmt.Errorf("threshold %d cannot be met: the step lists only %d functionaries", step.Threshold, len(step.Functionaries))
	}
	return nil
}

// checkThreshold enforces Step.Threshold on one signature-verified collection.
// A threshold of 0 or 1 is the original any-one-functionary rule and returns
// nil here; triageTrustedCollection already required one match.
//
// The count is a maximum matching between functionary entries and distinct
// signers. A key is identified by its public key material, never by key ID: a
// key ID is a label the policy or the envelope chose, so one key listed twice
// (a PEM entry and a KMS reference), or presented once inside a certificate
// and once raw, is still one signer and fills one slot. Certificates that
// assert a common identity (email, DNS name, workflow URI, subject) are one
// signer too, whatever their keys (thresholdCandidates). A signer whose key
// cannot be read does not count.
//
// When the step has a timestampConstraint, each counted signature must meet it
// with its own verified TSA times. The step-level check only needs one
// functionary's time, which would let an untimestamped countersignature ride
// on the first signer's token.
func (step Step) checkThreshold(statement source.CollectionVerificationResult, trustBundles map[string]TrustBundle, now time.Time) error {
	if step.Threshold <= 1 {
		return nil
	}

	eligible, keys, notes := step.thresholdCandidates(statement, trustBundles, now)
	matchedBy := maxFunctionaryMatching(eligible, keys)
	matched := 0
	var missing []string
	for j, k := range matchedBy {
		if k >= 0 {
			matched++
			continue
		}
		missing = append(missing, describeFunctionary(j, step.Functionaries[j]))
	}
	if matched >= step.Threshold {
		return nil
	}
	return ErrFunctionaryThresholdNotMet{Step: step.Name, Required: step.Threshold, Matched: matched, Missing: missing, Notes: notes}
}

// thresholdCandidates groups the collection's verifiers into signers and
// returns, per functionary, the set of signer indexes that satisfy it, with
// the number of distinct signers and a note for every verifier set aside.
//
// Two verifiers are one signer when they share the public key OR any identity
// a certificate asserts (signerTokens). A keyless (Fulcio) signature gets a
// fresh key on every run, so counting keys alone let one person meet a
// two-person rule by signing twice. Merging on any shared identity errs
// toward fewer signers: it can only refuse more, never count one person twice.
func (step Step) thresholdCandidates(statement source.CollectionVerificationResult, trustBundles map[string]TrustBundle, now time.Time) ([][]int, int, []string) {
	var notes []string
	var verifiers []cryptoutil.Verifier
	var tokens [][]string
	for _, v := range statement.Verifiers {
		if v == nil {
			continue
		}
		toks, err := signerTokens(v)
		if err != nil {
			notes = append(notes, fmt.Sprintf("a signature was not counted: %v", err))
			continue
		}
		if step.TimestampConstraint != nil {
			kid, _ := v.KeyID()
			if err := step.TimestampConstraint.Check(statement.VerifiedTimestampsByKeyID[kid], now); err != nil {
				notes = append(notes, fmt.Sprintf("key %s was not counted: %v", shortKey(strings.TrimPrefix(toks[0], "key:")), err))
				continue
			}
			if err := step.TimestampConstraint.checkSignerFreshness(v, now); err != nil {
				notes = append(notes, fmt.Sprintf("key %s was not counted: %v", shortKey(strings.TrimPrefix(toks[0], "key:")), err))
				continue
			}
		}
		verifiers = append(verifiers, v)
		tokens = append(tokens, toks)
	}

	signerOf, signers := signerGroups(tokens)
	eligible := make([][]int, len(step.Functionaries))
	for i, v := range verifiers {
		for j, f := range step.Functionaries {
			if !slices.Contains(eligible[j], signerOf[i]) && f.Validate(v, trustBundles) == nil {
				eligible[j] = append(eligible[j], signerOf[i])
			}
		}
	}
	return eligible, signers, notes
}

// signerGroups joins items that share any token (union-find) and returns each
// item's group index, numbered in first-seen order so the matching, and which
// functionary a refusal names, is the same on every run; and the group count.
func signerGroups(tokens [][]string) ([]int, int) {
	parent := make([]int, len(tokens))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	firstWith := map[string]int{}
	for i, toks := range tokens {
		for _, tok := range toks {
			j, seen := firstWith[tok]
			if !seen {
				firstWith[tok] = i
				continue
			}
			parent[find(i)] = find(j)
		}
	}
	groupOf := make([]int, len(tokens))
	index := map[int]int{}
	for i := range tokens {
		root := find(i)
		idx, ok := index[root]
		if !ok {
			idx = len(index)
			index[root] = idx
		}
		groupOf[i] = idx
	}
	return groupOf, len(index)
}

// signerTokens names what makes two verifiers the same signer. The first token
// is always the public key ("key:<id>"). A certificate adds every identity it
// asserts: each SAN email and DNS name (case-folded), each SAN URI, and its
// subject DN when that names a common name (a Fulcio leaf has no subject at
// all). A Fulcio CI certificate, one that carries a Build Signer URI, names a
// workflow: its URIs, and the Build Signer URI itself, count as the workflow
// whatever ref it ran at (workflowIdentity). Any other certificate's URIs are
// identities whole, since '@' may be part of the identity there.
func signerTokens(v cryptoutil.Verifier) ([]string, error) {
	key, err := publicKeyIdentity(v)
	if err != nil {
		return nil, err
	}
	tokens := []string{"key:" + key}
	raw, err := v.Bytes()
	if err != nil {
		return tokens, nil //nolint:nilerr // publicKeyIdentity read these bytes already; a raw key has no identity beyond itself
	}
	cert, err := cryptoutil.TryParseCertificate(raw)
	if err != nil || cert == nil {
		return tokens, nil //nolint:nilerr // not a certificate: a raw key is identified by its key alone
	}
	for _, e := range cert.EmailAddresses {
		tokens = append(tokens, "email:"+strings.ToLower(e))
	}
	for _, d := range cert.DNSNames {
		tokens = append(tokens, "dns:"+strings.ToLower(d))
	}
	tokens = append(tokens, uriTokens(cert)...)
	// Only a subject that names someone: an organisation-only DN ("O=Corp")
	// is shared by everyone the CA certifies and would merge distinct people.
	if cert.Subject.CommonName != "" {
		tokens = append(tokens, "subject:"+cert.Subject.String())
	}
	return tokens, nil
}

// uriTokens returns a certificate's URI identities. On a Fulcio CI
// certificate (a Build Signer URI is present) each SAN URI and the Build
// Signer URI become the workflow they name; otherwise each SAN URI is kept
// whole. An unreadable Fulcio extension block counts as not CI, which keeps
// URIs whole: that can only count a signer apart, so the threshold check
// stays as strict as the policy's own constraints, which read the same block.
func uriTokens(cert *x509.Certificate) []string {
	ext, err := certificate.ParseExtensions(cert.Extensions)
	ci := err == nil && ext.BuildSignerURI != ""
	tokens := make([]string, 0, len(cert.URIs)+1)
	for _, u := range cert.URIs {
		s := u.String()
		if ci {
			s = workflowIdentity(s)
		}
		tokens = append(tokens, "uri:"+s)
	}
	if ci {
		tokens = append(tokens, "uri:"+workflowIdentity(ext.BuildSignerURI))
	}
	return tokens
}

// workflowIdentity reduces a CI workflow URI to the workflow it names. A
// Fulcio Build Signer URI is "<workflow>@<ref>", where the ref is a branch, a
// tag or a commit SHA (".../release.yml@refs/heads/main",
// ".../release.yml@<sha>"), and the workflow file may have any name
// (".../ci/pipeline@..."). The URI is cut at the FIRST '@' in its path: a
// ref may itself contain '@' (refs/heads/feature@review), and a workflow
// path has none. Cutting too early only merges signers, which refuses more
// and never lets one signer fill two slots.
func workflowIdentity(s string) string {
	base := 0
	if scheme := strings.Index(s, "://"); scheme >= 0 {
		slash := strings.Index(s[scheme+3:], "/")
		if slash < 0 {
			return s
		}
		base = scheme + 3 + slash
	}
	if at := strings.Index(s[base:], "@"); at >= 0 {
		return s[:base+at]
	}
	return s
}

// maxFunctionaryMatching pairs functionaries with distinct keys (Kuhn's
// augmenting paths; a step lists a handful of functionaries, so the cubic bound
// is irrelevant). It returns, per functionary, the key index assigned or -1.
func maxFunctionaryMatching(eligible [][]int, keys int) []int {
	ownerOfKey := make([]int, keys)
	for i := range ownerOfKey {
		ownerOfKey[i] = -1
	}
	var augment func(j int, seen []bool) bool
	augment = func(j int, seen []bool) bool {
		for _, k := range eligible[j] {
			if seen[k] {
				continue
			}
			seen[k] = true
			if ownerOfKey[k] < 0 || augment(ownerOfKey[k], seen) {
				ownerOfKey[k] = j
				return true
			}
		}
		return false
	}
	for j := range eligible {
		augment(j, make([]bool, keys))
	}
	matchedBy := make([]int, len(eligible))
	for j := range matchedBy {
		matchedBy[j] = -1
	}
	for k, j := range ownerOfKey {
		if j >= 0 {
			matchedBy[j] = k
		}
	}
	return matchedBy
}

// publicKeyIdentity names a verifier by its public key material: the SHA-256
// key ID of the key itself, or of the leaf certificate's key.
func publicKeyIdentity(v cryptoutil.Verifier) (string, error) {
	raw, err := v.Bytes()
	if err != nil {
		return "", fmt.Errorf("read verifier key: %w", err)
	}
	pub, err := cryptoutil.UnmarshalPEMToPublicKey(raw)
	if err != nil {
		cert, certErr := cryptoutil.TryParseCertificate(raw)
		if certErr != nil {
			return "", fmt.Errorf("verifier key is neither a public key nor a certificate")
		}
		pub = cert.PublicKey
	}
	id, err := cryptoutil.GeneratePublicKeyID(pub, crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("derive key identity: %w", err)
	}
	return id, nil
}

func describeFunctionary(i int, f Functionary) string {
	if f.PublicKeyID != "" {
		return fmt.Sprintf("functionaries[%d] (publickeyid %s)", i, f.PublicKeyID)
	}
	c := f.CertConstraint
	parts := []string{"roots " + strings.Join(c.Roots, "|")}
	if c.CommonName != "" {
		parts = append(parts, "commonname "+c.CommonName)
	}
	if len(c.URIs) > 0 {
		parts = append(parts, "uris "+strings.Join(c.URIs, "|"))
	}
	if len(c.Emails) > 0 {
		parts = append(parts, "emails "+strings.Join(c.Emails, "|"))
	}
	return fmt.Sprintf("functionaries[%d] (certificate: %s)", i, strings.Join(parts, ", "))
}

func shortKey(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
