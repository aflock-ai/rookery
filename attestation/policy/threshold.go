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
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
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
	msg := fmt.Sprintf("step %s requires signatures from %d distinct functionaries, each with its own key; found %d", e.Step, e.Required, e.Matched)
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
// public keys. A key is identified by its public key material, never by key
// ID: a key ID is a label the policy or the envelope chose, so one key listed
// twice (a PEM entry and a KMS reference), or presented once inside a
// certificate and once raw, is still one signer and fills one slot. A signer
// whose key cannot be read does not count.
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

// thresholdCandidates groups the collection's verifiers by public key and
// returns, per functionary, the set of key indexes that satisfy it, with the
// number of distinct keys and a note for every verifier set aside.
func (step Step) thresholdCandidates(statement source.CollectionVerificationResult, trustBundles map[string]TrustBundle, now time.Time) ([][]int, int, []string) {
	var notes []string
	keyIndex := map[string]int{}
	// A slice in verifier order, not a map, so the matching (and which
	// functionary a refusal names) is the same on every run.
	eligible := make([][]int, len(step.Functionaries))

	for _, v := range statement.Verifiers {
		if v == nil {
			continue
		}
		identity, err := publicKeyIdentity(v)
		if err != nil {
			notes = append(notes, fmt.Sprintf("a signature was not counted: %v", err))
			continue
		}
		if step.TimestampConstraint != nil {
			kid, _ := v.KeyID()
			if err := step.TimestampConstraint.Check(statement.VerifiedTimestampsByKeyID[kid], now); err != nil {
				notes = append(notes, fmt.Sprintf("key %s was not counted: %v", shortKey(identity), err))
				continue
			}
		}
		idx, ok := keyIndex[identity]
		if !ok {
			idx = len(keyIndex)
			keyIndex[identity] = idx
		}
		for j, f := range step.Functionaries {
			if !slices.Contains(eligible[j], idx) && f.Validate(v, trustBundles) == nil {
				eligible[j] = append(eligible[j], idx)
			}
		}
	}
	return eligible, len(keyIndex), notes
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
